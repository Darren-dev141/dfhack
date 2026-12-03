# dfhack-lite (DF 0.47.05 SDL win64 only)

A stripped-down take on DFHack for one job: making Dwarf Fortress 0.47.05 world generation faster
without changing a single byte of its output.

DFHack's value here is its knowledge of the binary: global addresses (`symbols.xml`) and struct and
vtable layouts (df-structures, pre-computed in `hack/ruby/ruby-autogen-win.rb`). Its runtime
(console, Lua, Ruby, RPC server, plugin manager, per-frame hooks) is not needed during `-gen` and
is left out. dfhack-lite keeps the data and replaces the runtime with one small injected DLL.

Branch base: DFHack tag `0.47.05-r8` (`fed9f763`); df-structures submodule `afe7e908`.

## Files

| File | Role |
|---|---|
| `gen_layout.py` | Reads a DFHack 0.47.05-r8 install's `hack/symbols.xml` + `hack/ruby/ruby-autogen-win.rb`, emits `dfl_layout.h`, and `--check`s hand-written constants against it (exit 1 on any mismatch). |
| `dfl_layout.h` | Generated layout for PE stamp `0x6011FB69` / `SizeOfImage 0x1f22000`. Do not edit. |
| `df_accel.c` | Injected DLL. Verifies PE identity and exact opcode bytes at each hook site, then patches. H1: replaces DF's per-call linear scan of `world.history.events` for a figure's events with a global inverted index (same matches, same order, same 1000 cap). Optional `DF_ACCEL_H1_VERIFY=1` runs the original scan beside it and counts mismatches. `DF_ACCEL_DUMP` writes a canonical `world.history` JSON summary at export time. |
| `df_launch.c` | Starts DF suspended, injects the DLL, resumes. |
| `build.sh` | MinGW-w64 build (`GCC=... ./build.sh`). |

## Usage

```
python gen_layout.py --hack-dir <df>/hack --out dfl_layout.h --check df_accel.c
./build.sh
DF_ACCEL_H1=1 DF_ACCEL_DUMP=dump.json df_launch.exe <df dir> df_accel.dll -gen 20 5005 "SMALL REGION"
```

## Status (2026-12-03)

- Layout check: 18/18 constants in `df_accel.c` match DFHack's tables; a one-offset mutant is rejected.
- H1 exactness, year 300: 33,396 of 33,396 replaced scans verified against the original, 0 mismatches;
  exports and history dump byte-identical to an unpatched run.
- H1 exactness, year 1050 (seed 5005, SMALL REGION): `world_history.txt`, `world_sites_and_pops.txt`,
  `world_map.bmp`, `world_gen_param.txt` SHA-256 identical to unpatched reference exports;
  1,199,722 events, 95,592 figures.
- Timing: H1 year-1050 run 354.8 s wall on a machine under competing load. That run is classed
  CONTAMINATED and is not a speedup claim. Clean baselines are still owed.

Not a general DFHack replacement: one DF build, worldgen only, no scripting.
