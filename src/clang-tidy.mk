#
# src/clang-tidy.mk
#
# For the license, see the LICENSE file in the root directory.
#

CLANG_TIDY = clang-tidy
# The checks to run can be overridden: make clang-tidy CLANG_TIDY_CHECKS='...'
# Disabled checks:
# - insecureAPI: flags memcpy/strncpy etc., also in system and glib headers
# - optin.performance.Padding: struct layout advice, not a defect
# - optin.core.EnumCastOutOfRange: libtpms flag enums are used as bit masks
CLANG_TIDY_CHECKS = -*,clang-diagnostic-*,clang-analyzer-*,\
	-clang-analyzer-security.insecureAPI.*,\
	-clang-analyzer-optin.performance.Padding,\
	-clang-analyzer-optin.core.EnumCastOutOfRange
# --warnings-as-errors makes clang-tidy exit with an error when it reports a warning
CLANG_TIDY_OPTS = --quiet --checks='$(strip $(CLANG_TIDY_CHECKS))' --warnings-as-errors='*'

# $(call clang_tidy_flags,CFLAGS) extracts the -I and -D flags from CFLAGS
clang_tidy_flags = $(shell echo '$(1)' | grep -oE -- '-[ID] ?[^ 	]+' | tr '\n' ' ')

# $(call clang_tidy,CFLAGS,FILES) runs clang-tidy on each of the files with the
# -I and -D flags found in CFLAGS; all files are checked and the result is a
# failure if the check of any file failed
clang_tidy = rc=0; for f in $(2); do \
		$(CLANG_TIDY) $(CLANG_TIDY_OPTS) $$f -- $(DEFS) -I. -I$(top_builddir) $(CPPFLAGS) \
			$(call clang_tidy_flags,$(1)) || rc=1; \
	done; exit $$rc
