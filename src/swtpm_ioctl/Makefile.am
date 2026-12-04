#
# src/cuse_tpm_ioctl/Makefile.am
#
# For the license, see the LICENSE file in the root directory.
#

MY_CFLAGS = @MY_CFLAGS@
MY_LDFLAGS = @MY_LDFLAGS@

noinst_HEADERS =

bin_PROGRAMS = \
	swtpm_ioctl

swtpm_ioctl_SOURCES = tpm_ioctl.c

swtpm_ioctl_CFLAGS = \
	-I$(top_builddir)/include \
	-I$(top_srcdir)/include \
	$(MY_CFLAGS) \
	$(CFLAGS) \
	$(HARDENING_CFLAGS)

swtpm_ioctl_LDFLAGS = \
	$(MY_LDFLAGS) \
	$(HARDENING_LDFLAGS)

EXTRA_DIST = \
	README

CLEANFILES = *.gcno *.gcda *.gcov

include $(top_srcdir)/src/cppcheck.mk

cppcheck:
	@$(call cppcheck_common) \
		$(call cppcheck_flags,$(swtpm_ioctl_CFLAGS)) \
		$(addprefix $(srcdir)/,$(filter %.c,$(swtpm_ioctl_SOURCES)))

include $(top_srcdir)/src/clang-analyze.mk

clang-analyze:
	@$(call clang_analyze,$(swtpm_ioctl_CFLAGS),\
		$(addprefix $(srcdir)/,$(filter %.c,$(swtpm_ioctl_SOURCES))))

include $(top_srcdir)/src/clang-tidy.mk

clang-tidy:
	@$(call clang_tidy,$(swtpm_ioctl_CFLAGS),\
		$(addprefix $(srcdir)/,$(filter %.c,$(swtpm_ioctl_SOURCES))))

.PHONY: cppcheck clang-analyze clang-tidy
