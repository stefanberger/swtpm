#
# src/clang-analyze.mk
#
# For the license, see the LICENSE file in the root directory.
#

CLANG = clang
# Text output avoids that .plist files get written; -analyzer-werror makes
# clang exit with an error when the analyzer reports a warning.
CLANG_ANALYZE_OPTS = --analyze -Xclang -analyzer-output=text -Xanalyzer -analyzer-werror

# $(call clang_analyze_flags,CFLAGS) extracts the -I and -D flags from CFLAGS
clang_analyze_flags = $(shell echo '$(1)' | grep -oE -- '-[ID] ?[^ 	]+' | tr '\n' ' ')

# $(call clang_analyze,CFLAGS,FILES) analyzes each of the files with the -I and
# -D flags found in CFLAGS; all files are analyzed and the result is a failure
# if the analysis of any file failed
clang_analyze = rc=0; for f in $(2); do \
		$(CLANG) $(CLANG_ANALYZE_OPTS) $(DEFS) -I. -I$(top_builddir) $(CPPFLAGS) \
			$(call clang_analyze_flags,$(1)) $$f || rc=1; \
	done; exit $$rc
