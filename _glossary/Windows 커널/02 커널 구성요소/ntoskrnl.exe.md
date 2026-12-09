---
title: "ntoskrnl.exe"
ko: "NT 커널 이미지"
kind: file
aliases: ["ntoskrnl", "ntkrnlmp"]
summary: "Windows 커널 본체 파일. 실행부(Executive)와 커널 계층이 함께 들어 있다."
defined_in: "C:\\Windows\\System32\\ntoskrnl.exe"
related: ["[[Executive]]", "[[HAL]]", "[[Function prefixes]]", "[[Symbols]]"]
status: draft
---

## 어떻게 쓰이나

- 경로: `C:\Windows\System32\ntoskrnl.exe`. WinDbg에서는 모듈 이름 `nt`로 보인다(`nt!PsLookupProcessByProcessId`).
- [[Object Manager]], [[IO Manager]], [[Memory Manager]], [[Process Manager]], [[Security Reference Monitor]], [[Configuration Manager]] 등이 모두 이 안에 있다.
- 심볼 파일 이름은 `ntkrnlmp.pdb`(멀티프로세서 커널).

## 헷갈리는 점

- 커널 = ntoskrnl.exe 하나가 아니다. [[HAL]], [[win32k.sys]], 각종 드라이버도 커널 모드에서 돈다.

## 확인 방법

- WinDbg: `lm m nt`, `x nt!Ps*`
