---
title: "IoFreeMdl"
ko: "MDL 해제"
kind: function
summary: "IoFreeMdl 루틴은 호출자가 할당한 메모리 디스크립터 리스트(MDL)를 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iofreemdl"
---

## 공식 설명

> The IoFreeMdl routine releases a caller-allocated memory descriptor list (MDL).

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Mdl` | in | Pointer to the MDL to be released. |  |

## 출처

- Microsoft Learn: [IoFreeMdl](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iofreemdl)
