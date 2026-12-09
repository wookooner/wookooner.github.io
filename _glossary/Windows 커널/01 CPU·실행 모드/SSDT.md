---
title: "SSDT"
ko: "시스템 서비스 디스크립터 테이블"
kind: struct
aliases: ["KiServiceTable", "KeServiceDescriptorTable", "System Service Descriptor Table", "Shadow SSDT"]
summary: "System Service Descriptor Table. 시스템 콜 번호 → 커널 함수(Nt*)를 찾는 표."
defined_in: "ntoskrnl.exe · 내부 데이터"
related: ["[[System call]]", "[[KiSystemCall64]]", "[[PatchGuard]]", "[[win32k.sys]]"]
status: draft
---

## 어떻게 쓰이나

- `KeServiceDescriptorTable`이 표 정보를, `KiServiceTable`이 실제 항목 배열을 가진다.
- x64에서 각 항목은 함수 주소가 아니라 `KiServiceTable` 기준 **상대 오프셋**(하위 4비트는 스택 인자 개수)이다.
- GUI 시스템 콜용 [[win32k.sys]] 표는 별도(Shadow SSDT, `KeServiceDescriptorTableShadow`).

## 헷갈리는 점

- 옛 루트킷은 SSDT 항목을 바꿔치는 후킹을 했지만, x64에서는 [[PatchGuard]]가 감시해서 BSOD가 난다.
- x64에서는 `KeServiceDescriptorTable`이 익스포트되지 않는다(x86과 다름).

## 확인 방법

- `dps nt!KiServiceTable L10`은 x64에서 오프셋이라 그대로 읽으면 안 된다. 오프셋 >> 4 + 표 주소로 계산.
