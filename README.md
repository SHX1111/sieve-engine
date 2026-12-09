# Sieve Engine

**Sieve**(Windows 메모리 스캐너 · 트레이너)의 **스캔 엔진**을 공개한 포트폴리오 저장소입니다.
치트엔진과 같은 방식(값 스캔 → 좁히기, 값 고정, AOB, 포인터 스캔)으로 동작하지만, 치트엔진 소스는 쓰지 않고 **처음부터 따로 설계**했습니다.

![Sieve demo](docs/demo.gif)

> 위 화면은 Sieve 앱 전체입니다. 이 저장소에는 그 아래에서 도는 **엔진 코어, 테스트, 콘솔 예제**만 들어 있습니다.
> 앱 화면(Direct3D 11 + Dear ImGui), 트레이너, 코드 접근 추적은 비공개입니다.

| | |
|---|---|
| 언어 · 플랫폼 | C++17, Win32 API, Windows 10/11 64비트 (32비트 대상 프로세스도 지원) |
| 엔진 규모 | 약 4,200줄 (`src/core`), 외부 라이브러리 없음 |
| 테스트 | `tests/engine_test.cpp` — 실제 대상 프로세스를 띄워 **145개 검사**, 모두 통과 |
| 빌드 | MinGW-w64 크로스 빌드(`build_mingw.sh`) 또는 CMake + MSVC |

---

## 무엇을 하나요

| 기능 | 설명 |
|---|---|
| **값 스캔** | 1·2·4·8바이트 정수, Float, Double, 글자(UTF-8 / UTF-16, 대소문자 무시는 유니코드까지), 바이트 배열. 정확한 값 · 보다 큼/작음 · 사이 · 모르는 값 → 늘었음 · 줄었음 · 바뀜 · 그대로 · N만큼 늘었음. 되돌리기(Undo) 지원 |
| **Smart Scan** | 형식을 고르지 않고 화면에 보이는 값(`1,500` · `75.5` · 이름)을 그대로 넣으면, 그 값이 저장될 수 있는 형식을 **동시에** 찾고 값이 바뀔 때마다 맞지 않는 형식을 떨어뜨립니다 |
| **포인터 스캔** | 게임을 다시 켜도 같은 값을 가리키는 `game.exe+1A2B0 → 10 → 8` 경로를 찾고, 재시작 뒤 새 주소로 다시 맞춰 봅니다(Rescan) |
| **AOB 패턴** | `48 8B 05 ?? ?? ?? ?? 89`처럼 와일드카드가 들어간 바이트 패턴 검색. 읽을 수 없는 페이지가 섞여 있어도 나머지는 찾습니다 |
| **주소 식** | `"My Game.exe"+1A2B0 -> 10 -> -8` 같은 문자열을 파싱하고 다시 문자열로 되돌립니다(왕복 보장) |
| **값 고정** | 잠근 값을 타이머로 계속 다시 씁니다. 풀거나 바꿀 때 진행 중인 쓰기를 기다려서 옛 값이 한 번 더 써지지 않습니다 |
| **Safe by Design** | 안티치트 · 온라인 게임 · Windows 필수 프로세스 · 보안 프로그램에는 **연결하지 않습니다** |
| **진단** | 읽기 속도, 스캔 처리량, AOB, 포인터 맵 등 엔진 벤치마크 (대상의 값은 바꾸지 않음) |

## 구조

```mermaid
flowchart LR
    UI["앱 화면 (비공개)<br/>또는 examples/sieve_cli"] --> Guard
    UI --> Smart["SmartScan<br/>형식별 레인"]
    Smart --> Scan["ScanSession<br/>첫 스캔 / 다음 스캔"]
    UI --> Scan
    UI --> Ptr["PointerScanner"]
    UI --> Aob["PatternScan"]
    UI --> Freeze["FreezeService"]
    UI --> Expr["AddressExpr"]
    Scan --> Regions["RegionMap"]
    Ptr --> Regions
    Aob --> Regions
    Regions --> Proc["Process<br/>ReadProcessMemory · 모듈"]
    Guard["Guard<br/>Safe by Design"] --> Proc
    Scan -. 백그라운드 작업 .-> Par["Parallel<br/>Job · ParallelFor"]
    Ptr -.-> Par
    Aob -.-> Par
```

| 파일 | 역할 |
|---|---|
| `Process` | 프로세스 목록 · 열기 · 메모리 읽기/쓰기 · 모듈 목록, WOW64(32비트) 구분 |
| `RegionMap` | 스캔할 가치가 있는 메모리 영역 고르기(쓰기 가능 · 실행 · 매핑 여부), 맞닿은 영역 합치기 |
| `ScanSession` | 첫 스캔 / 다음 스캔, 후보 저장, 되돌리기 |
| `SmartScan` | 형식마다 `ScanSession` 하나(레인)를 두고 한 작업 안에서 차례로 돌림 |
| `PointerScanner` | 포인터 맵 → 역방향 탐색 → 모듈 기준 경로 |
| `PatternScan` | 와일드카드 바이트 패턴 (SSE2 첫 바이트 탐색) |
| `FreezeService` | 값 고정 타이머 |
| `AddressExpr` | 재시작 후에도 쓸 수 있는 주소 문자열 파싱 · 계산 · 출력 |
| `Guard` | 연결 전/연결 중 안전 검사 |
| `Parallel.h` | 진행률 · 취소 · 상태 문자열이 있는 백그라운드 `Job`, `ParallelFor` (메모리 부족 시에도 앱이 죽지 않음) |
| `I18n` | 한국어 원문 + 영어 표, 문장 단위 `Tf()` 형식 문자열, 영어 단수형(`1 thread`) |
| `Benchmark` | 엔진 성능 측정 · 시스템 정보 |

## 설계에서 신경 쓴 점

**1. 후보 저장 방식을 블록마다 고릅니다 (adaptive blocks)**
주소 공간을 블록으로 나누고, 블록마다 남은 후보를 둘 중 더 작은 형태로 저장합니다.
- *sparse*: 정렬된 오프셋 + 그 자리의 지난 값
- *dense*: 블록 바이트 전체 사본 + 정렬 칸마다 1비트

'모르는 값'으로 시작하면 dense, 정확한 값이면 sparse로 시작하고, 스캔할 때마다 블록이 다시 고릅니다. 그래서 수 GB를 훑는 첫 스캔과 후보 몇 개짜리 다음 스캔이 둘 다 메모리를 적게 씁니다. 되돌리기 한도는 `min(512MB, 남은 RAM의 1/4)`입니다.

**2. Smart Scan은 '레인'으로 돌립니다**
`1500`을 넣으면 4바이트 · Float · Double을, `12.5`면 Float · Double을, 글자면 UTF-8 · UTF-16을 각각 독립된 `ScanSession`(레인)으로 찾습니다. 진행률은 레인 수로 나눠 하나로 이어 붙입니다.
값이 바뀔 때마다 후보가 0이 된 레인, 새 값이 그 형식으로 읽히지 않는 레인(정수 레인에 `12.5`)이 빠집니다. 하나만 남으면 `TakeSingle()`로 일반 스캔에 넘겨줍니다. 처음에 하나도 안 나오면 1·2바이트까지 넓혀 다시 찾습니다.

**3. 경계에서 값을 놓치지 않습니다**
- 맞닿은 두 메모리 영역에 걸친 값과 AOB 패턴도 찾습니다.
- 블록 시작 주소가 정렬되지 않아도 정렬 칸을 놓치지 않습니다.
- `> 40000`처럼 부호 없는 범위에만 들어가는 2/4/8바이트 비교는 부호 없이 합니다.
- Float 일치 범위는 입력한 소수 자릿수에 맞춥니다(`1.5e-3`).

**4. Safe by Design**
연결 **전**에 확인합니다.
1. 안티치트 모듈(EasyAntiCheat, BattlEye, Vanguard, GameGuard, XIGNCODE3, ACE, HoYoProtect 등)이 이미 올라와 있는지
2. 게임 폴더에 안티치트가 들어 있고 그 서비스가 지금 돌고 있는지
3. 대표 온라인 게임인지
4. Windows 필수 프로세스(`IsProcessCritical`, csrss · lsass 등)나 보안 프로그램인지

하나라도 해당하면 열지 않습니다. 연결 **중**에도 모듈을 다시 보다가 안티치트가 올라오면 끊습니다.
모듈 이름은 정확히 · 접두사 · 접미사로만 비교해서 `notbeclient.dll` 같은 비슷한 이름을 잘못 막지 않습니다. 폴더 검사는 Program Files 같은 공용 폴더에서 멈춰, 옆에 안티치트가 설치된 일반 싱글 게임을 막지 않습니다.

**5. 번역은 조각이 아니라 문장 단위입니다**
`Tf("후보 %s개", n)` → `"%s candidates"`처럼 형식 문자열째 번역합니다. 그래서 어순이 달라도 자연스럽고, `I18nSelfCheck()`가 원문과 번역의 `%` 변환이 같은지 검사합니다(`gnu_printf` 속성으로 컴파일 때도 확인).

## 성능

`engine_test.exe`의 벤치마크 출력입니다. Wine 9, Xeon 2.1GHz 2스레드 가상 머신에서 측정했기 때문에 실제 PC에서는 더 빠릅니다.

| 항목 | 결과 |
|---|---|
| 메모리 읽기 | 624 MB/s (768 MB, 1스레드) |
| 첫 스캔 (4바이트 정확한 값) | 208 MB/s |
| AOB 패턴 | 559 MB/s |
| 다음 스캔 (후보 17개) | 4 ms |

## 빌드와 테스트

**MinGW-w64 (Linux에서 크로스 빌드)**
```bash
sudo apt install g++-mingw-w64-x86-64-posix
./build_mingw.sh
# build/libsieve_engine.a, engine_test.exe, target.exe, sieve_cli.exe
```

**MSVC**
```bat
cmake -B build -A x64
cmake --build build --config Release
```

**테스트**
`target.exe`와 `engine_test.exe`를 같은 폴더에 두고 `engine_test.exe`를 실행합니다.
테스트가 `target.exe`를 띄워 파이프로 값을 바꿔 가며 다음을 확인합니다.
- 실제 스캔, 쓰기, 고정, AOB, 포인터 재탐색
- 대상이 스캔 도중 종료되는 경우
- 가드의 오탐 / 미탐
- 유니코드 대소문자, 읽을 수 없는 페이지

```
== attach
== exact / increased-by
...
145 passed, 0 failed
```

## 콘솔 예제

`examples/sieve_cli.cpp`는 엔진만으로 만든 160줄짜리 콘솔 프런트엔드입니다. 앱과 같은 가드를 거칩니다.

```
> sieve_cli target.exe
attached to target.exe (pid 32, 64-bit)
> find 777
  1 found · 56 ms · 249 MB/s
   1  7FFFFE8920F8                 4 bytes  777
> next 770
  type settled: 4 bytes
   1  7FFFFE8920F8                 4 bytes  770
> write 1 9999
  written
```

명령: `find <값>` · `next <값>` · `up` · `down` · `changed` · `same` · `list` · `write <줄> <값>` · `undo` · `new` · `quit`

## Sieve 앱 (비공개)

| Smart Scan과 하나씩 확인하기 | 시험 값 확인 |
|---|---|
| ![smart scan](docs/smart_scan.png) | ![verify](docs/verify.png) |

| 재실행 후에도 값 찾기 (포인터) | 안티치트가 도는 게임은 연결하지 않음 |
|---|---|
| ![pointer](docs/pointer.png) | ![guard](docs/guard.png) |

| 전문가 모드 | English |
|---|---|
| ![expert](docs/expert.png) | ![english](docs/en_find.png) |

앱은 이 엔진 위에 다음을 더한 것입니다.
- Direct3D 11 + Dear ImGui 화면: 자체 제목 표시줄, GPU 블러 유리 재질, Windows 11 Mica
- 간편 / 전문가 모드
- 후보를 하나씩 시험해 보는 확인 창
- WeMod 같은 트레이너(전역 단축키)
- 하드웨어 브레이크포인트 접근 추적

## 사용 범위

싱글플레이 게임 모딩, 직접 만든 프로그램 디버깅, 리버스 엔지니어링 공부용입니다.
온라인 게임이나 안티치트를 우회하는 기능은 넣지 않으며, 코드 주입이나 탐지 회피 기능도 없습니다.

---

## English summary

**Sieve Engine** is the memory-scanning core of *Sieve*, a Windows memory scanner and trainer written from scratch in C++17 and Win32 (no Cheat Engine code). This public repository holds the engine, its tests and a small console example; the desktop app (Direct3D 11 + Dear ImGui UI, trainer, access tracer) is private.

- **Scanning.** Value scans cover 1/2/4/8-byte ints, float, double, UTF-8/UTF-16 text (Unicode case folding) and byte arrays. Each scanned block stores its candidates *adaptively*, as sparse offsets or a dense bitmap plus a snapshot, whichever is smaller. Scans can be undone.
- **Smart Scan.** One `ScanSession` per plausible type (a "lane"), run inside a single job. Lanes drop out as the value changes, and the survivor becomes a normal scan.
- **Pointers and patterns.** Pointer scan with rescan after restart, wildcard AOB search (SSE2), and round-trippable address expressions such as `"game.exe"+1A2B0 -> 10 -> -8`.
- **Freezing.** Locked values are written back on a timer, and unlocking waits for an in-flight write.
- **Safe by Design.** The engine refuses anti-cheat-protected games, online games, critical system processes and security software, both before attaching and while attached. Module matching is anchored (no substring false positives).
- **Tests.** 145 checks run against a real target process: scans, writes, freezing, pointer rescan, the target exiting mid-scan, and guard precision.
- **Build.** `./build_mingw.sh` (MinGW-w64) or CMake + MSVC.

## 만든 사람

**Synapse_CAT** (NEKO) · Discord `t1_5hark`

## 저작권

Copyright © 2026 Synapse_CAT. All rights reserved.
포트폴리오 열람용으로 공개한 코드입니다. 오픈 소스 라이선스를 붙이지 않았으므로, 허락 없이 복제 · 수정 · 재배포할 수 없습니다.
