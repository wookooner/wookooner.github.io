---
title: "Debug Print Filter"
ko: "디버그 출력 필터"
kind: setting
aliases: ["Kd_DEFAULT_Mask", "Debug Print Filter DEFAULT"]
summary: "커널 DbgPrint 출력을 보이게 하는 레지스트리 키. Vista 이후 기본으로 대부분의 DbgPrint 출력이 걸러진다."
defined_in: "레지스트리 · SYSTEM 하이브 (Session Manager)"
related: ["[[DbgPrint]]", "[[WinDbg]]"]
status: draft
---

## 어떻게 쓰이나

- 키: `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Debug Print Filter` (없으면 만든다).
- 값: DWORD `DEFAULT` = `0xF` (또는 `0xFFFFFFFF`) → 재부팅.
- 재부팅 없이 디버거에서 바로: `ed nt!Kd_DEFAULT_Mask 0xF`.
- 출력은 WinDbg 또는 DebugView(Sysinternals, "Capture Kernel" 켜기)에서 본다.

## 헷갈리는 점

- [[DbgPrint]]가 "안 찍힌다"면 대부분 이 필터 때문이다.
- `DbgPrintEx`는 구성요소 ID와 수준을 지정해 더 세밀하게 거른다.
