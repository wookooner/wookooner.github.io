---
title: "CrashControl"
ko: "크래시 덤프 설정"
kind: setting
aliases: ["HKLM\\SYSTEM\\CurrentControlSet\\Control\\CrashControl", "CrashDumpEnabled", "MEMORY.DMP", "Minidump", "CrashOnCtrlScroll"]
summary: "BSOD 때 메모리 덤프를 어떻게 남길지 정하는 레지스트리 키. HKLM\\SYSTEM\\CurrentControlSet\\Control\\CrashControl."
defined_in: "레지스트리 · SYSTEM 하이브"
related: ["[[Bug check]]", "[[Bug check codes]]", "[[WinDbg commands]]"]
status: draft
---

## 어떻게 쓰이나

- `CrashDumpEnabled`: 0 = 없음, 1 = 전체 메모리 덤프, 2 = 커널 메모리 덤프, 3 = 작은 덤프(미니덤프), 7 = 자동 메모리 덤프.
- `DumpFile`(기본 `%SystemRoot%\MEMORY.DMP`), `MinidumpDir`(기본 `%SystemRoot%\Minidump`), `AutoReboot`.
- GUI: 시스템 속성 → 고급 → 시작 및 복구.
- 키보드로 일부러 BSOD를 내는 설정 `CrashOnCtrlScroll`은 이 키가 아니라 키보드 드라이버 키(`Services\kbdhid\Parameters` 또는 `Services\i8042prt\Parameters`)에 둔다. 결과는 `MANUALLY_INITIATED_CRASH`(0xE2).

## 헷갈리는 점

- 작은 덤프에는 스택·일부 정보만 있어서 풀·객체 분석이 어렵다. 커널 연구에선 커널 또는 전체 덤프를 쓴다.
- 덤프에는 메모리 내용(비밀번호, 키 등)이 들어갈 수 있다. 외부로 보내기 전 주의.

## 확인 방법

- 덤프 열기: WinDbg → Open dump file → `!analyze -v`
