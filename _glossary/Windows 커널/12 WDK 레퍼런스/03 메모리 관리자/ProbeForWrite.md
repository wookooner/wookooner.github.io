---
title: "ProbeForWrite"
ko: "사용자 버퍼 쓰기 검사"
kind: function
summary: "ProbeForWrite 루틴은 사용자 모드 버퍼가 실제로 주소 공간의 사용자 모드 영역에 있고, 쓰기 가능하며, 올바르게 정렬되어 있는지 검사한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[ProbeForRead]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-probeforwrite"
---

## 공식 설명

> The ProbeForWrite routine checks that a user-mode buffer actually resides in the user-mode portion of the address space, is writable, and is correctly aligned.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Address` | in, out | Specifies the beginning of the user-mode buffer. |  |
| `Length` | in | Specifies the length, in bytes, of the user-mode buffer. |  |
| `Alignment` | in | Specifies the required alignment, in bytes, of the beginning of the user-mode buffer. |  |

## 출처

- Microsoft Learn: [ProbeForWrite](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-probeforwrite)
