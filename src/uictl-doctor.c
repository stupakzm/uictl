/* uictl-doctor — what is wrong with this user's uictl setup (M17).
 *
 * Read-only and unprivileged: it never connects to the daemon (that could
 * start one) and opens no device. Exit status: 0 no problems, 1 problems.
 *
 * It includes the daemon's source, as fuzz/fuzz_frame.c does, so that the
 * registry, the profiles and the key policy are read by the daemon's own
 * loader. A second parser here would be wrong exactly when someone is
 * relying on it.
 */
#define main uictld_main_not_used
#include "uictld.c"
#undef main

#include <dirent.h>
#include <stdarg.h>
#include <sys/mman.h>

static int problems;

__attribute__((format(printf, 1, 2))) static void problem(const char *fmt,
                                                          ...) {
  va_list ap;
  va_start(ap, fmt);
  printf("problem: ");
  vprintf(fmt, ap);
  printf("\n");
  va_end(ap);
  problems++;
}

/* The loader's lines that report success. Everything else it prints is a
   complaint, so a message added to the daemon later shows up here as a
   problem rather than disappearing. */
static int is_routine(const char *line) {
  static const char *const routine[] = {
      "uictld: key profiles:",   "uictld: configuration from " SYS_CONFIG_DIR,
      "' registered as '",       "uictld:   bound to ",
      "(before the policy file", "keycode(s) allowed",
  };
  for (size_t i = 0; i < sizeof(routine) / sizeof(routine[0]); i++)
    if (strstr(line, routine[i]))
      return 1;
  return 0;
}

static struct timespec newest_config; /* last change to a file in use */

static void note_change(int dirfd, const char *name) {
  struct stat st;
  if (dirfd < 0 || fstatat(dirfd, name, &st, 0) < 0)
    return;
  if (st.st_ctim.tv_sec > newest_config.tv_sec ||
      (st.st_ctim.tv_sec == newest_config.tv_sec &&
       st.st_ctim.tv_nsec > newest_config.tv_nsec))
    newest_config = st.st_ctim;
}

/* Load the configuration as the daemon would, turning its complaints on
   stderr into problems. */
static int load_config(void) {
  int mem = memfd_create("uictl-doctor", MFD_CLOEXEC);
  int saved = fcntl(STDERR_FILENO, F_DUPFD_CLOEXEC, 3);
  if (mem < 0 || saved < 0 || dup2(mem, STDERR_FILENO) < 0) {
    perror("uictl-doctor: capture the loader's messages");
    return -1;
  }
  int bad = profiles_init() != 0 || config_open(0) < 0;
  if (!bad) {
    load_client_registry();
    load_key_policy();
    note_change(g_cfg_dirfd, "clients");
    note_change(g_cfg_dirfd, "policy");
    for (unsigned i = PRESET_COUNT; i < profiles_len; i++)
      note_change(g_cfg_pdfd, profiles[i].name);
    config_close();
  }
  dup2(saved, STDERR_FILENO);
  close(saved);

  FILE *f = lseek(mem, 0, SEEK_SET) == 0 ? fdopen(mem, "r") : NULL;
  if (!f) {
    perror("uictl-doctor: read the loader's messages");
    return -1;
  }
  char line[1024];
  while (fgets(line, sizeof(line), f)) {
    line[strcspn(line, "\n")] = '\0';
    if (!is_routine(line))
      problem("%s", strncmp(line, "uictld: ", 8) == 0 ? line + 8 : line);
  }
  fclose(f);
  return bad ? -1 : 0;
}

/* The keys a client can really press: key_policy() is the daemon's whole
   answer (deny-list, allowlist, profile). */
static void print_keys(unsigned profile) {
  char why[128];
  int any = 0;
  for (unsigned code = 1; code <= UINPUT_KEY_CODE_MAX; code++) {
    unsigned lo = code;
    while (code <= UINPUT_KEY_CODE_MAX &&
           key_policy(profile, (uint16_t)code, -1, why, sizeof(why)) == OK)
      code++;
    if (code == lo)
      continue;
    printf(code - 1 == lo ? " %u" : " %u-%u", lo, code - 1);
    any = 1;
  }
  if (!any)
    printf(" none");
}

static void check_clients(void) {
  for (int i = 0; i < registry_len; i++) {
    const struct client_reg *r = &registry[i];
    printf("client %s: %s, %u/s%s%s, %s%s, keys", r->name, class_name(r->cl),
           rate_classes[r->cl].per_sec,
           (r->roles & ROLE_CONFIRM) ? ", confirm" : "",
           (r->roles & ROLE_CONFIRMER) ? ", confirmer" : "",
           r->has_exe ? "exe=" : "any program", r->exe);
    print_keys(r->profile);
    printf("\n");

    if (!g_cfg_system)
      continue; /* the user can edit the registry itself */
    struct stat st;
    if (!r->has_exe) {
      if (r->profile != PROFILE_NONE)
        problem("client %s may press keys but has no exe=, so any program "
                "of yours can use its name",
                r->name);
    } else if (lstat(r->exe, &st) < 0) {
      problem("client %s is bound to %s: %s", r->name, r->exe,
              strerror(errno));
    } else if (!S_ISREG(st.st_mode) || st.st_uid != 0 || (st.st_mode & 022)) {
      problem("client %s is bound to %s, which is not a root-owned regular "
              "file without group/world write",
              r->name, r->exe);
    }
  }
  printf("any other client: %s, %u/s, keys none\n",
         class_name(CLASS_UNTRUSTED), rate_classes[CLASS_UNTRUSTED].per_sec);
}

/* First line of /proc/PID/FILE, or of its first NUL-terminated string. */
static int proc_line(const char *pid, const char *file, char *out,
                     size_t len) {
  char path[300];
  snprintf(path, sizeof(path), "/proc/%s/%s", pid, file);
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0)
    return -1;
  ssize_t n = read(fd, out, len - 1);
  close(fd);
  if (n <= 0)
    return -1;
  out[n] = '\0';
  out[strcspn(out, "\n")] = '\0';
  return 0;
}

/* When the process started, on the wall clock that file times use. Rounded
   up: the kernel truncates to a clock tick, which would make a file written
   just before the start look newer than it. */
static int start_time(const char *pid, struct timespec *out) {
  char stat_line[1024];
  unsigned long long ticks;
  if (proc_line(pid, "stat", stat_line, sizeof(stat_line)) < 0)
    return -1;
  /* Field 22, counted from after the parenthesised name. */
  const char *p = strrchr(stat_line, ')');
  if (!p || sscanf(p + 1,
                   " %*c %*s %*s %*s %*s %*s %*s %*s %*s %*s %*s %*s %*s %*s "
                   "%*s %*s %*s %*s %*s %llu",
                   &ticks) != 1)
    return -1;
  struct timespec real, boot;
  clock_gettime(CLOCK_REALTIME, &real);
  clock_gettime(CLOCK_BOOTTIME, &boot);
  long long hz = sysconf(_SC_CLK_TCK);
  long long ns = (real.tv_sec - boot.tv_sec) * 1000000000LL + real.tv_nsec -
                 boot.tv_nsec + ((long long)ticks + 1) * (1000000000LL / hz);
  out->tv_sec = (time_t)(ns / 1000000000LL);
  out->tv_nsec = (long)(ns % 1000000000LL);
  return 0;
}

static int older(const struct timespec *a, const struct timespec *b) {
  return a->tv_sec < b->tv_sec ||
         (a->tv_sec == b->tv_sec && a->tv_nsec < b->tv_nsec);
}

static void check_daemon(const char *pid) {
  char exe[512] = "?", label[256] = "AppArmor state unknown";
  /* cmdline, not exe: the daemon is non-dumpable, so its exe link is not
     readable by the user it runs as. */
  proc_line(pid, "cmdline", exe, sizeof(exe));
  proc_line(pid, "attr/current", label, sizeof(label));
  printf("daemon: pid %s, %s, %s\n", pid, exe, label);
  if (!strstr(label, "(enforce)"))
    problem("the daemon (pid %s) is not confined by an enforcing AppArmor "
            "profile",
            pid);

  struct timespec started;
  struct stat st;
  if (start_time(pid, &started) < 0) {
    problem("cannot tell when the daemon (pid %s) started", pid);
    return;
  }
  if (older(&started, &newest_config))
    problem("the configuration changed after the daemon (pid %s) started, "
            "and it is read only at startup: restart it",
            pid);
  if (exe[0] == '/' && stat(exe, &st) == 0 && older(&started, &st.st_ctim))
    problem("%s was replaced after the daemon (pid %s) started: restart it",
            exe, pid);
}

static void check_daemons(void) {
  int fd = open("/proc", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  DIR *d = fd < 0 ? NULL : fdopendir(fd);
  if (!d) {
    problem("cannot read /proc: %s", strerror(errno));
    return;
  }
  int found = 0;
  for (struct dirent *e; (e = readdir(d));) {
    char comm[64];
    struct stat st;
    if (e->d_name[0] < '0' || e->d_name[0] > '9' ||
        fstatat(fd, e->d_name, &st, 0) < 0 || st.st_uid != getuid() ||
        proc_line(e->d_name, "comm", comm, sizeof(comm)) < 0 ||
        strcmp(comm, "uictld") != 0)
      continue;
    check_daemon(e->d_name);
    found = 1;
  }
  closedir(d);
  if (found)
    return;

  const char *xdg = getenv("XDG_RUNTIME_DIR");
  char path[300];
  struct stat st;
  snprintf(path, sizeof(path), "%s/uictld.sock", xdg ? xdg : "");
  if (lstat(path, &st) == 0 && S_ISSOCK(st.st_mode))
    printf("daemon: not running; %s exists\n", path);
  else
    problem("no daemon is running and there is no socket at %s", path);
}

static void check_bypass(void) {
  const struct group *gr = getgrnam("input");
  if (gr && have_group(gr->gr_gid) != 0)
    problem("you are in group input: every program of yours can read every "
            "keystroke");
  if (access("/dev/uinput", W_OK) == 0)
    problem("every program of yours can open /dev/uinput directly, around "
            "uictld");
}

int main(int argc, char *argv[]) {
  if (argc != 1) {
    fprintf(stderr, "usage: %s\n", argv[0]);
    return 2;
  }
  if (!getenv("HOME")) {
    fprintf(stderr, "uictl-doctor: HOME is not set\n");
    return 2;
  }
  int loaded = load_config();
  printf("config: %s\n", g_cfg_path);
  if (loaded == 0)
    check_clients();
  else
    problem("the configuration could not be loaded");
  check_daemons();
  check_bypass();
  if (!problems)
    printf("no problems found\n");
  return problems ? 1 : 0;
}
