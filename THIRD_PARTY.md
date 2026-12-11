# Third-party code

nakis itself is MIT (see LICENSE).

The following subpackages are derived from tsudoku and remain under the GNU
General Public License, version 3:

- `nakis/mux` — tsumux, from `mux/` of SUDOKU-ASCII/tsudoku
- `nakis/enc` — session handshake and stream layer, from `session/`
- `nakis/enc/sudoku` — sudoku codecs, from `sudoku/`
- `nakis/doh` — DoH resolver, from `doh/`

Copyright (C) SUDOKU-ASCII. The original project and its license are at
https://github.com/SUDOKU-ASCII/tsudoku.

The websocket package is based on the minimal RFC 6455 implementation supplied
with the task workspace; its original authorship is not stated there.

Redistribution of binaries that include the GPLv3-derived subpackages has to
comply with GPLv3 for those parts. The MIT license continues to cover the
nakis-original code.
