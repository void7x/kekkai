# Coverage-Guided Fuzzing for C/C++ Software

A local-first fuzzing prototype built around **libpng 1.6.59**. The work focused on a reviewed C harness, AFL++-instrumented builds, coverage checks, and sanitizer replay.

## What I tried to do

I wanted to test how a C/C++ parser handled input by running a bounded AFL++ fuzzing campaign against libpng.

## What went wrong

The work was limited to one target and one five-minute campaign. That gave me a result for this libpng test, but it was not enough to make claims about other C/C++ libraries or about the absence of vulnerabilities.

## What I did

- Built a reviewed C harness for libpng 1.6.59.
- Prepared AFL++-instrumented builds.
- Checked that the build produced coverage feedback.
- Replayed the retained inputs with AddressSanitizer (ASan) and UndefinedBehaviorSanitizer (UBSan).

## What I found

- The bounded campaign completed **280,452 executions** in five minutes.
- **262 retained inputs** passed ASan/UBSan replay.

These results describe this test run. They do not prove that libpng or other software is free of vulnerabilities.

## What I would do next

I would repeat the work against more authorised C/C++ targets, then compare results across separate runs. I would keep each target's build settings and test results recorded.

## Tools used

C, C/C++, libpng 1.6.59, AFL++, ASan, UBSan.

## Project scope

This is a research prototype. The completed work covers the libpng 1.6.59 pilot described above. It should not be read as a general-purpose scanner or as proof that a zero-day vulnerability was found.
