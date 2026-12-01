#
# src/cppcheck.mk
#
# For the license, see the LICENSE file in the root directory.
#

CPPCHECK = cppcheck
CPPCHECK_OPTS = --enable=warning,performance,portability --inline-suppr \
		--error-exitcode=1 \
		--quiet -j $(shell nproc 2>/dev/null || echo 1) \
		--template='{file}:{line}:{column}: {severity}: {message} [{id}]'

# $(call cppcheck_flags,CFLAGS) extracts the -I and -D flags from CFLAGS
cppcheck_flags = $(shell echo '$(1)' | grep -oE -- '-[ID] ?[^ 	]+' | tr '\n' ' ')
cppcheck_common = $(CPPCHECK) $(CPPCHECK_OPTS) $(DEFS) -D__GNUC__=12 -D__GNUC_MINOR__=0 -D__linux__ -D__unix__ -D__x86_64__ -I. \
		  --include=$(top_builddir)/config.h
