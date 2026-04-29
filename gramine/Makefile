# TALOS Gramine Integration Makefile
# Two tracer modes (both kept):
#   ptrace  — tracer.c  (native ptrace, works on host Linux)
#   gramine — gramine_tracer.py  (Gramine-native, TEE/SGX-compatible)
#
# Usage:
#   make              build python.manifest
#   make test         smoke-test gramine_tracer.py via gramine-direct
#   make test DEBUG=1 same with debug log level
#   make test-ptrace  baseline test with ptrace tracer
#   make clean

ARCH_LIBDIR  ?= /lib/$(shell cc -dumpmachine)
PYTHON3      := $(shell which python3)

ifeq ($(DEBUG),1)
GRAMINE_LOG_LEVEL = debug
else
GRAMINE_LOG_LEVEL = none
endif

.PHONY: all test test-ptrace clean distclean

all: python.manifest syslog/

# ---- Manifest generation ----------------------------------------

python.manifest: python.manifest.template
	gramine-manifest \
		--no-check \
		-Dlog_level=$(GRAMINE_LOG_LEVEL) \
		-Darch_libdir=$(ARCH_LIBDIR) \
		-Dentrypoint=$(PYTHON3) \
		$< > $@

syslog/:
	mkdir -p syslog

# ---- Gramine-native SC-CFI test ---------------------------------

test: gramine_tracer.py syslog/
	@echo "=== TALOS Gramine Tracer — smoke test (gramine-direct) ==="
	GRAMINE_LOG_LEVEL=$(GRAMINE_LOG_LEVEL) \
	python3 gramine_tracer.py 30 python3 \
		-c "import os, hashlib; [hashlib.sha256(str(i).encode()).digest() for i in range(10)]"

# ---- ptrace baseline test (native, no Gramine) ------------------

test-ptrace: ../tracer
	@echo "=== TALOS ptrace Tracer — baseline smoke test ==="
	../tracer 30 python3 \
		-c "import os, hashlib; [hashlib.sha256(str(i).encode()).digest() for i in range(10)]"

../tracer:
	$(MAKE) -C .. tracer

# ---- Cleanup ----------------------------------------------------

clean:
	$(RM) python.manifest
	$(RM) -r syslog/

distclean: clean
	$(RM) -r __pycache__
