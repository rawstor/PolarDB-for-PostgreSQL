PROTO_INC := ../../src/include
CXX       ?= g++

ifdef RAWSTOR_DIR
  RAWSTOR_CFLAGS := -I$(RAWSTOR_DIR)/include
  RAWSTOR_LIBS   := -L$(RAWSTOR_DIR)/src/.libs -Wl,-rpath,$(RAWSTOR_DIR)/src/.libs -lrawstor
else
  RAWSTOR_CFLAGS := $(shell pkg-config --cflags librawstor 2>/dev/null)
  RAWSTOR_LIBS   := $(shell pkg-config --libs librawstor 2>/dev/null || echo -lrawstor)
endif

CXXFLAGS ?= -std=c++20 -O2 -g -Wall -Wextra -pthread
LDFLAGS  ?= -pthread

all: rawstor-pgfsd rawstor-pgfs-cli

rawstor-pgfsd: rawstor_pgfsd.cpp $(PROTO_INC)/polar_vfs/polar_rawstor_proto.h
	$(CXX) $(CXXFLAGS) -I$(PROTO_INC) $(RAWSTOR_CFLAGS) -o $@ rawstor_pgfsd.cpp $(RAWSTOR_LIBS) -lxxhash $(LDFLAGS)

rawstor-pgfs-cli: rawstor_pgfs_cli.cpp $(PROTO_INC)/polar_vfs/polar_rawstor_proto.h
	$(CXX) $(CXXFLAGS) -I$(PROTO_INC) -o $@ rawstor_pgfs_cli.cpp

clean:
	rm -f rawstor-pgfsd rawstor-pgfs-cli

.PHONY: all clean

.PHONY: check-protocol check-wal
check-wal: rawstor-pgfs-cli
check-protocol check-wal: rawstor_pgfsd.cpp scripts/flush_fault.cpp
	@set -e; dir=$$(mktemp -d); trap 'rm -f "$$dir/rawstor-pgfsd"; rmdir "$$dir"' EXIT; \
	$(CXX) $(CXXFLAGS) -I$(PROTO_INC) $(RAWSTOR_CFLAGS) -o "$$dir/rawstor-pgfsd" $(filter %.cpp,$^) \
	    -Wl,--wrap=rawstor_object_pwrite,--wrap=rawstor_object_flush $(RAWSTOR_LIBS) -lxxhash $(LDFLAGS); \
	PGFSD_BIN="$$dir/rawstor-pgfsd" PGFS_TEST_FLUSH_FAULT=1 bash scripts/test_$(@:check-%=%).sh
