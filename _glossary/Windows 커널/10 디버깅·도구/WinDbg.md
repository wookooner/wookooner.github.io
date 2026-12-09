---
title: "WinDbg"
ko: "Windows 디버거"
kind: tool
aliases: ["windbg.exe", "kd.exe", "WinDbg Preview", "kd"]
summary: "Microsoft의 Windows 디버거. 사용자 모드와 커널 모드 디버깅, 크래시 덤프 분석에 쓴다."
related: ["[[WinDbg commands]]", "[[Kernel debug settings]]", "[[Symbols]]", "[[Bug check]]"]
status: draft
---

## 어떻게 쓰이나

- 새 WinDbg(예전 이름 WinDbg Preview, `winget install Microsoft.WinDbg`)와 Windows SDK에 들어 있는 클래식 WinDbg/kd가 있다.
- 커널 디버깅은 보통 두 대(호스트 + 대상 VM)로 한다. → [[Kernel debug settings]]
- 덤프 분석: BSOD 덤프를 열고 `!analyze -v`. → [[CrashControl]]
- 심볼이 있어야 구조체·함수 이름이 보인다. → [[Symbols]], [[NT_SYMBOL_PATH|_NT_SYMBOL_PATH]]

## 헷갈리는 점

- 명령 세 종류: 일반 명령(`k`, `dt`), 메타 명령(`.reload`처럼 점으로 시작), 확장 명령(`!process`처럼 느낌표로 시작).
- Time Travel Debugging(TTD)은 사용자 모드 전용이다.
