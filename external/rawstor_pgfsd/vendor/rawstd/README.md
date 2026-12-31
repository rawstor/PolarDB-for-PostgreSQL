These three unmodified headers by Vasily Stepanov come from
[librawstor at a1febe45](https://github.com/rawstor/librawstor/tree/a1febe45e5826b7d3e2dfb7b2da4ad61bd80b6d3/librawstd/include/rawstd).
The upstream package builds librawstd as a private library and omits these
headers from its installation. The installed-library build uses this copy.
The upstream license is in COPYING.LESSER with the GPL text in COPYING.

When updating, copy caspaxos.hpp, coro.hpp and gpp.hpp together from the
same revision, update the source link, and test both Makefile build modes.
