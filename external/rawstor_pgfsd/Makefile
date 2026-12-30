PROTO_INC := ../../src/include
CXX       ?= g++

ifdef RAWSTOR_DIR
  RAWSTD_INC ?= $(RAWSTOR_DIR)/librawstd/include
  RAWSTOR_CFLAGS := -I$(RAWSTOR_DIR)/include -I$(RAWSTD_INC)
  RAWSTOR_LIBS   := -L$(RAWSTOR_DIR)/src/.libs -Wl,-rpath,$(RAWSTOR_DIR)/src/.libs -lrawstor
else
  RAWSTOR_PC := $(shell pkg-config --exists rawstor && echo rawstor || echo librawstor)
  RAWSTD_INC ?= vendor
  RAWSTOR_CFLAGS := -I$(RAWSTD_INC) $(shell pkg-config --cflags $(RAWSTOR_PC) 2>/dev/null)
  RAWSTOR_LIBS   := $(shell pkg-config --libs $(RAWSTOR_PC) 2>/dev/null || echo -lrawstor)
endif

CXXFLAGS ?= -std=c++20 -O2 -g -Wall -Wextra -pthread
LDFLAGS  ?= -pthread

all: rawstor-pgfsd rawstor-pgfs-cli

RAWSTD_HEADERS := $(addprefix $(RAWSTD_INC)/rawstd/,caspaxos.hpp coro.hpp gpp.hpp)

rawstor-pgfsd: rawstor_pgfsd.cpp pgfs_caspaxos.hpp $(RAWSTD_HEADERS) $(PROTO_INC)/polar_vfs/polar_rawstor_proto.h
	$(CXX) $(CXXFLAGS) -I$(PROTO_INC) $(RAWSTOR_CFLAGS) -o $@ rawstor_pgfsd.cpp $(RAWSTOR_LIBS) -lxxhash -lssl -lcrypto $(LDFLAGS)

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
	    -Wl,--wrap=rawstor_object_pwrite,--wrap=rawstor_object_flush $(RAWSTOR_LIBS) -lxxhash -lssl -lcrypto $(LDFLAGS); \
	PGFSD_BIN="$$dir/rawstor-pgfsd" PGFS_TEST_FLUSH_FAULT=1 bash scripts/test_$(@:check-%=%).sh
