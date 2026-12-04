#
# src/utils/Makefile.am
#
# For the license, see the COPYING file in the root directory.
#

MY_CFLAGS = @MY_CFLAGS@
MY_LDFLAGS = @MY_LDFLAGS@

noinst_HEADERS = \
	swtpm_utils.h

noinst_LTLIBRARIES = \
	libswtpm_utils.la

libswtpm_utils_la_CFLAGS = \
	-I$(top_srcdir)/include \
	$(MY_CFLAGS) \
	$(CFLAGS) \
	$(HARDENING_CFLAGS) \
	$(GLIB_CFLAGS) \
	$(JSON_GLIB_CFLAGS)

libswtpm_utils_la_LDFLAGS = \
	$(MY_LDFLAGS) \
	$(HARDENING_LDFLAGS) \
	$(JSON_GLIB_LIBS)

libswtpm_utils_la_SOURCES = \
	swtpm_utils.c

include $(top_srcdir)/src/cppcheck.mk

cppcheck:
	@$(call cppcheck_common) \
		$(call cppcheck_flags,$(libswtpm_utils_la_CFLAGS)) \
		$(addprefix $(srcdir)/,$(filter %.c,$(libswtpm_utils_la_SOURCES)))

include $(top_srcdir)/src/clang-analyze.mk

clang-analyze:
	@$(call clang_analyze,$(libswtpm_utils_la_CFLAGS),\
		$(addprefix $(srcdir)/,$(filter %.c,$(libswtpm_utils_la_SOURCES))))

include $(top_srcdir)/src/clang-tidy.mk

clang-tidy:
	@$(call clang_tidy,$(libswtpm_utils_la_CFLAGS),\
		$(addprefix $(srcdir)/,$(filter %.c,$(libswtpm_utils_la_SOURCES))))

.PHONY: cppcheck clang-analyze clang-tidy
