/* M11: the key-group table in src/platform/uinput.c, checked against the
   kernel's own key names.

   No daemon, no device, no socket: it links the platform file and asks
   uinput_key_in_group() questions. The daemon is not allowed to include
   <linux/input-event-codes.h>, and this file is where that header is used
   to check the table that exists so the daemon never has to.

   Prints one line per fact (`OK ...`, `FAIL ...`) and `SIZE group n` lines
   that test_m11_profiles.py uses to work out how many keys each built-in
   preset must contain, so the preset sizes are derived from the groups
   rather than typed in a second place. Exit status is the failure count. */
#include "platform/uinput.h"
#include <linux/input-event-codes.h>
#include <stdio.h>
#include <string.h>

static int failures;

#define CHECK(cond, ...)                                                       \
  do {                                                                         \
    if (cond) {                                                                \
      printf("OK   ");                                                         \
    } else {                                                                   \
      printf("FAIL ");                                                         \
      failures++;                                                              \
    }                                                                          \
    printf(__VA_ARGS__);                                                       \
    printf("\n");                                                              \
  } while (0)

static int in_group(unsigned code, enum uinput_key_group g) {
  return uinput_key_in_group((uint16_t)code, g);
}

/* How many groups claim this code. */
static int group_count(unsigned code) {
  int n = 0;
  for (int g = 0; g < UINPUT_GROUP__COUNT; g++)
    n += in_group(code, (enum uinput_key_group)g);
  return n;
}

static void expect_in(const char *label, enum uinput_key_group g,
                      const unsigned *codes, size_t n) {
  for (size_t i = 0; i < n; i++)
    CHECK(in_group(codes[i], g), "%s: code %u is in `%s`", label, codes[i],
          uinput_group_name(g));
}

int main(void) {
  CHECK(uinput_key_group_selftest() == 0, "the group table passes its selftest");

  /* A sample from each group, by kernel name. The ranges in the table are
     what is under test, so each group gets keys from both ends and the
     middle - a range with a wrong endpoint is the likely mistake. */
  static const unsigned letters[] = {KEY_A, KEY_Q, KEY_P, KEY_L, KEY_Z, KEY_M,
                                     KEY_S, KEY_E};
  static const unsigned digits[] = {KEY_1, KEY_5, KEY_9, KEY_0};
  static const unsigned punct[] = {KEY_MINUS,     KEY_EQUAL,  KEY_LEFTBRACE,
                                   KEY_RIGHTBRACE, KEY_SEMICOLON,
                                   KEY_APOSTROPHE, KEY_GRAVE, KEY_BACKSLASH,
                                   KEY_COMMA,     KEY_DOT,    KEY_SLASH,
                                   KEY_102ND};
  static const unsigned space[] = {KEY_SPACE, KEY_ENTER, KEY_TAB,
                                   KEY_BACKSPACE};
  static const unsigned shift[] = {KEY_LEFTSHIFT, KEY_RIGHTSHIFT};
  static const unsigned edit[] = {KEY_INSERT, KEY_DELETE, KEY_HOME, KEY_END,
                                  KEY_PAGEUP, KEY_PAGEDOWN};
  static const unsigned nav[] = {KEY_UP, KEY_DOWN, KEY_LEFT, KEY_RIGHT};
  static const unsigned numpad[] = {KEY_KP0, KEY_KP5, KEY_KP9, KEY_KPENTER,
                                    KEY_KPDOT, KEY_KPPLUS, KEY_KPMINUS,
                                    KEY_KPASTERISK, KEY_KPSLASH, KEY_NUMLOCK};
  static const unsigned ctrl[] = {KEY_LEFTCTRL, KEY_RIGHTCTRL};
  static const unsigned alt[] = {KEY_LEFTALT, KEY_RIGHTALT};
  static const unsigned meta[] = {KEY_LEFTMETA, KEY_RIGHTMETA};
  static const unsigned fkeys[] = {KEY_F1, KEY_F10, KEY_F11, KEY_F12, KEY_F13,
                                   KEY_F18, KEY_F24};
  static const unsigned media[] = {KEY_MUTE,     KEY_VOLUMEDOWN, KEY_VOLUMEUP,
                                   KEY_PLAYPAUSE, KEY_NEXTSONG,
                                   KEY_PREVIOUSSONG, KEY_STOPCD, KEY_MICMUTE};
  static const unsigned system[] = {KEY_ESC,  KEY_CAPSLOCK, KEY_SCROLLLOCK,
                                    KEY_PAUSE, KEY_COMPOSE, KEY_MENU};

#define EXPECT(name, G, arr) expect_in(name, G, arr, sizeof(arr) / sizeof(arr[0]))
  EXPECT("letters", UINPUT_GROUP_LETTERS, letters);
  EXPECT("digits", UINPUT_GROUP_DIGITS, digits);
  EXPECT("punct", UINPUT_GROUP_PUNCT, punct);
  EXPECT("space", UINPUT_GROUP_SPACE, space);
  EXPECT("shift", UINPUT_GROUP_SHIFT, shift);
  EXPECT("edit", UINPUT_GROUP_EDIT, edit);
  EXPECT("nav", UINPUT_GROUP_NAV, nav);
  EXPECT("numpad", UINPUT_GROUP_NUMPAD, numpad);
  EXPECT("ctrl", UINPUT_GROUP_CTRL, ctrl);
  EXPECT("alt", UINPUT_GROUP_ALT, alt);
  EXPECT("meta", UINPUT_GROUP_META, meta);
  EXPECT("fkeys", UINPUT_GROUP_FKEYS, fkeys);
  EXPECT("media", UINPUT_GROUP_MEDIA, media);
  EXPECT("system", UINPUT_GROUP_SYSTEM, system);

  /* The groups that matter for safety must not leak into each other: a
     profile that removes `ctrl` must not remove a letter, and the
     function keys that sit in the middle of the kernel's table must be
     exactly the ones named. */
  CHECK(!in_group(KEY_A, UINPUT_GROUP_CTRL) &&
            !in_group(KEY_LEFTCTRL, UINPUT_GROUP_LETTERS),
        "ctrl and letters do not overlap");
  CHECK(!in_group(KEY_KPENTER, UINPUT_GROUP_SPACE) &&
            in_group(KEY_KPENTER, UINPUT_GROUP_NUMPAD),
        "keypad Enter is numpad, not space");
  CHECK(!in_group(KEY_F12 + 1, UINPUT_GROUP_FKEYS) &&
            !in_group(KEY_F13 - 1, UINPUT_GROUP_FKEYS) &&
            !in_group(KEY_F24 + 1, UINPUT_GROUP_FKEYS),
        "fkeys stop exactly at F12/F13 boundaries and after F24");

  /* Keys that are in NO group, so no profile built from groups can grant
     or remove them by accident: the destructive ones the deny-list owns,
     and the pointer buttons, which the keyboard device does not carry. */
  static const unsigned ungrouped[] = {KEY_POWER,        KEY_SLEEP,
                                       KEY_BRIGHTNESSUP, KEY_FN,
                                       BTN_LEFT,         BTN_RIGHT,
                                       BTN_EXTRA,        KEY_RESERVED};
  for (size_t i = 0; i < sizeof(ungrouped) / sizeof(ungrouped[0]); i++)
    CHECK(group_count(ungrouped[i]) == 0, "code %u is in no group",
          ungrouped[i]);

  /* Names round-trip, and a bogus one is refused rather than guessed. */
  for (int g = 0; g < UINPUT_GROUP__COUNT; g++) {
    enum uinput_key_group back = UINPUT_GROUP__COUNT;
    int rc = uinput_group_from_name(uinput_group_name((enum uinput_key_group)g),
                                    &back);
    CHECK(rc == 0 && back == (enum uinput_key_group)g,
          "group `%s` round-trips through its name",
          uinput_group_name((enum uinput_key_group)g));
  }
  enum uinput_key_group unused;
  CHECK(uinput_group_from_name("fkey", &unused) < 0 &&
            uinput_group_from_name("FKEYS", &unused) < 0 &&
            uinput_group_from_name("", &unused) < 0,
        "near-miss group names are refused");

  /* Sizes, for the preset arithmetic in test_m11_profiles.py. */
  for (int g = 0; g < UINPUT_GROUP__COUNT; g++) {
    int n = 0;
    for (unsigned code = 1; code <= KEY_MAX; code++)
      n += in_group(code, (enum uinput_key_group)g);
    printf("SIZE %s %d\n", uinput_group_name((enum uinput_key_group)g), n);
  }
  printf("KEYMAX %d\n", KEY_MAX);

  printf("%s\n", failures ? "== FAIL ==" : "== PASS ==");
  return failures ? 1 : 0;
}
