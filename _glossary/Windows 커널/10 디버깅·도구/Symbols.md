---
title: "심볼 (PDB)"
ko: "Symbols (PDB)"
kind: tool
aliases: ["PDB", "Symbol file", "심볼 파일", "Symbol server", "심볼 서버", "ntkrnlmp.pdb"]
summary: "함수·변수·구조체 이름과 주소의 대응을 담은 디버그 정보 파일(.pdb). 이게 있어야 디버거에서 이름이 보인다."
related: ["[[NT_SYMBOL_PATH]]", "[[WinDbg]]", "[[WinDbg commands]]"]
autolink: false
status: draft
---

## 어떻게 쓰이나

- Microsoft는 Windows 바이너리의 공개 심볼을 심볼 서버(`msdl.microsoft.com`)로 제공한다. 함수 이름, 전역 변수, 많은 커널 구조체 타입이 들어 있다.
- 커널 심볼 파일 이름은 `ntkrnlmp.pdb`.
- 직접 만든 드라이버는 빌드 때 생긴 비공개 PDB(지역 변수, 소스 줄 정보까지 포함)를 쓴다.
- 경로 설정: [[NT_SYMBOL_PATH|_NT_SYMBOL_PATH]].

## 헷갈리는 점

- 공개 심볼에 없는 내부 구조는 볼 수 없다. 그럴 땐 리버싱이나 공개 연구 자료에 의존하고, 출처·버전을 기록한다.
- 바이너리와 PDB 버전이 정확히 맞아야 한다. 업데이트 후엔 다시 받는다.

## 확인 방법

- WinDbg: `.reload /f`, `lm v m nt`, `!sym noisy`
