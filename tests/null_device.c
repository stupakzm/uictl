/* A uinput_open() that cannot reach /dev/uinput. Linked over the real one
   with -Wl,--wrap=uinput_open, so a suite can run the whole daemon
   unattended: every event it injects goes to /dev/null. */
#include "platform/uinput.h"
#include <fcntl.h>

int __wrap_uinput_open(struct uinput_devs *devs, uint32_t *caps_out);

int __wrap_uinput_open(struct uinput_devs *devs, uint32_t *caps_out) {
  devs->pointer = open("/dev/null", O_WRONLY | O_CLOEXEC);
  devs->keyboard = open("/dev/null", O_WRONLY | O_CLOEXEC);
  *caps_out = UINPUT_CAP__ALL;
  return devs->pointer < 0 || devs->keyboard < 0 ? -1 : 0;
}
