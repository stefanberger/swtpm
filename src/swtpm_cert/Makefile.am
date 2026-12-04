#
# src/swtpm_cert/Makefile.am
#
# For the license, see the LICENSE file in the root directory.
#

MY_CFLAGS = @MY_CFLAGS@
MY_LDFLAGS = @MY_LDFLAGS@

noinst_HEADERS =

bin_PROGRAMS =

bin_PROGRAMS += \
	swtpm_cert

swtpm_cert_SOURCES = \
	ek-cert.c

swtpm_cert_CFLAGS = \
	-I$(top_builddir)/include \
	-I$(top_srcdir)/include \
	$(MY_CFLAGS) \
	$(CFLAGS) \
	$(GMP_CFLAGS) \
	$(GLIB_CFLAGS)

swtpm_cert_LDFLAGS = \
	$(MY_LDFLAGS) \
	$(HARDENING_LDFLAGS) \
	$(GLIB_LDFLAGS)

ek-cert.o : tpm_asn1.h

swtpm_cert_LDADD = \
	$(LIBTASN1_LIBS) \
	$(GMP_LIBS) \
	$(LIBCRYPTO_LIBS) \
	$(GLIB_LIBS)

tpm_asn1.h : tpm.asn
	asn1Parser -o $@ $^ 

EXTRA_DIST = \
	tpm.asn \
	tpm_asn1.h \
	README

CLEANFILES = *.gcno *.gcda *.gcov

include $(top_srcdir)/src/cppcheck.mk

cppcheck:
	@$(call cppcheck_common) \
		$(call cppcheck_flags,$(swtpm_cert_CFLAGS)) \
		$(addprefix $(srcdir)/,$(filter %.c,$(swtpm_cert_SOURCES)))

include $(top_srcdir)/src/clang-analyze.mk

clang-analyze:
	@$(call clang_analyze,$(swtpm_cert_CFLAGS),\
		$(addprefix $(srcdir)/,$(filter %.c,$(swtpm_cert_SOURCES))))

include $(top_srcdir)/src/clang-tidy.mk

clang-tidy:
	@$(call clang_tidy,$(swtpm_cert_CFLAGS),\
		$(addprefix $(srcdir)/,$(filter %.c,$(swtpm_cert_SOURCES))))

.PHONY: cppcheck clang-analyze clang-tidy
