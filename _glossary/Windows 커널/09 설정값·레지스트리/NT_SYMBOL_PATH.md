---
title: "_NT_SYMBOL_PATH"
ko: "심볼 경로 환경 변수"
kind: setting
aliases: ["_NT_SYMBOL_PATH", "Symbol path", "심볼 경로", ".symfix", ".sympath"]
summary: "디버거가 심볼(PDB)을 찾을 경로를 지정하는 환경 변수. 보통 Microsoft 심볼 서버와 로컬 캐시를 지정한다."
defined_in: "환경 변수 (디버거가 읽음)"
related: ["[[Symbols]]", "[[WinDbg]]", "[[WinDbg commands]]"]
status: draft
---

## 어떻게 쓰이나

- 예: `srv*C:\Symbols*https://msdl.microsoft.com/download/symbols` (로컬 캐시 `C:\Symbols`, 없으면 서버에서 받음).
- WinDbg 안에서는 `.symfix C:\Symbols` → `.reload`로 같은 효과.
- WinDbg 외에 Process Explorer, Process Monitor, 일부 리버싱 도구도 이 변수를 읽는다.

## 헷갈리는 점

- 심볼이 안 맞으면 `dt nt!_EPROCESS`가 실패하거나 스택이 엉뚱하게 보인다. `.reload /f`, `!sym noisy`로 원인 확인. → [[Symbols]]
- 환경 변수라 이름이 밑줄로 시작한다. 이 노트의 파일 이름에는 밑줄이 없다(Jekyll이 밑줄 파일을 무시하기 때문).

## 확인 방법

- 명령 프롬프트: `echo %_NT_SYMBOL_PATH%`; WinDbg: `.sympath`
