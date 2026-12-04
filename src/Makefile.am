#
# src/Makefile.am
#
# For the license, see the COPYING file in the root directory.
#

SUBDIRS = \
	utils \
	swtpm \
	swtpm_bios \
	swtpm_cert \
	swtpm_ioctl \
	swtpm_localca \
	swtpm_setup

if WITH_SELINUX
SUBDIRS += \
	selinux
endif

sysusersdir = $(prefix)/lib/sysusers.d
sysusers_DATA = swtpm-sysusers.conf

tmpfilesdir = $(prefix)/lib/tmpfiles.d
tmpfiles_DATA = swtpm-tmpfiles.conf

EXTRA_DIST = \
	clang-analyze.mk \
	clang-tidy.mk \
	cppcheck.mk \
	swtpm-sysusers.conf \
	swtpm-tmpfiles.conf

cppcheck:
	@for dir in $(SUBDIRS); do \
		test "$$dir" = "selinux" && continue; \
		$(MAKE) -C $$dir $(AM_MAKEFLAGS) $@ || exit 1; \
	done

clang-analyze:
	@for dir in $(SUBDIRS); do \
		test "$$dir" = "selinux" && continue; \
		$(MAKE) -C $$dir $(AM_MAKEFLAGS) $@ || exit 1; \
	done

clang-tidy:
	@for dir in $(SUBDIRS); do \
		test "$$dir" = "selinux" && continue; \
		$(MAKE) -C $$dir $(AM_MAKEFLAGS) $@ || exit 1; \
	done

.PHONY: cppcheck clang-analyze clang-tidy
