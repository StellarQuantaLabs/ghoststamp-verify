# Third party licenses

`verify.py`, `ghoststamp_verify.py`, `ml_dsa.py` and `selftest.py` contain no
third party code. They use only the Python standard library.

`ghoststamp-verifier.html` vendors two MIT licensed packages, inlined in
readable source rather than compiled. The MIT License requires that the
copyright notice and the permission notice be included in all copies or
substantial portions of the software, so they are reproduced both here and in
the header of the vendored block inside the page itself.

## @noble/hashes 2.4.0

Copyright (c) 2022 Paul Miller (https://paulmillr.com)

## @noble/post-quantum 0.7.1

Copyright (c) 2024 Paul Miller (https://paulmillr.com)

## The MIT License, applying to both

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software is furnished to do so,
subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

## Verifying this is the real thing

These are published packages, not something this repository invented:

    npm pack @noble/hashes@2.4.0 @noble/post-quantum@0.7.1
