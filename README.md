# bindelta

A dependency-free Python CLI for release investigations. Find what changed between a known-good binary and a candidate build, then turn the measurements into a triage note.

| Start here | What you get |
| --- | --- |
| [Inspect a binary](#run-it) | Section sizes, flags and SHA-256 digests |
| [Compare two releases](#reproduce-a-release-investigation) | Added, removed and changed sections, JSON output and CI exit codes |
| [Draft an AI triage note](#ai-integration) | An optional local Ollama summary based on the measured diff |

**Try the included demo:** `python examples/smoke.py` compiles two small C builds and checks that the message change appears in the read-only data section. Requires Python and a C compiler.

| Artifact | Support |
| --- | --- |
| Linux and other ELF-based builds | ELF32 and ELF64, little- and big-endian section tables |
| Windows executables and DLLs | PE32 and PE32+ |
| macOS and Homebrew artifacts | Thin 32- and 64-bit Mach-O |

## Run it

Requires Python 3.10 or later. Run these from the repository root. On Windows, use `py -3` if `python` is unavailable.

```sh
python bindelta.py inspect path/to/program
python bindelta.py diff builds/known-good builds/candidate
python bindelta.py diff builds/known-good builds/candidate --json --check
```

The report shows added, removed and changed sections, declared size, on-disk size, flags and SHA-256 digests. Both files also get a whole-file digest. A difference outside named sections is visible through the whole-file check.

`--check` gives CI a stable exit status. **0** means identical, **1** means different and **2** means the input could not be inspected. Without `--check`, a successful comparison returns 0 even if the files differ.

## Reproduce a release investigation

```sh
python examples/smoke.py
python -m unittest discover -s tests -v
```

The smoke test needs a C compiler and runs on Linux or macOS. It changes a message between two small builds and checks that the read-only data section appears in the diff. The test suite also creates Windows PE, Mach-O and ELF fixtures in memory, covering truncated files, extended ELF indexes, duplicate names, zero-fill sections and exact-file checks.

## AI integration

```sh
python bindelta.py diff builds/known-good builds/candidate --ollama-model llama3.2:1b
```

With a local Ollama server running and the indicated model installed, this command requests an optional investigation note from Ollama's loopback API. The model receives a bounded list of numbered changes with status and size measurements. Paths, section names and raw binary bytes stay out of the model request. The exact diff still prints if the model times out or is unavailable. The project tests the request and fallback using a mocked transport.

Review the generated note against the diff. The model can suggest where to look next. Only the deterministic report decides the exit status.

## Format boundaries

Cross-platform describes both the tool and the files it reads. A Windows machine can inspect an ELF file and a Linux machine can inspect a PE file. Universal Mach-O containers, raw COFF objects and proprietary console package formats are outside the current parser. Thin Mach-O slices can be extracted with platform tooling.

Named sections are matched by name and occurrence. The tool reports byte and metadata differences, which may be caused by build IDs, compiler changes, padding or debug symbols. It does not determine runtime behaviour or diagnose a regression from bytes alone.

## Design references

- [ELF generic ABI section headers](https://refspecs.linuxfoundation.org/elf/gabi4%2B/ch4.sheader.html)
- [Microsoft PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [Apple Mach-O structures](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h)
- [Ollama generate API](https://github.com/ollama/ollama/blob/main/docs/api.md)
