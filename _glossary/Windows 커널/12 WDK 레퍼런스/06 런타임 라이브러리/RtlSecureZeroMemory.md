---
title: "RtlSecureZeroMemory"
ko: "메모리를 안전하게 0으로 채우기"
kind: function
summary: "컴파일러가 최적화로 없애지 않도록 보장된 방식으로 메모리 블록을 0으로 채운다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
related: ["[[RtlZeroMemory]]", "[[RtlFillVolatileMemory]]", "[[RtlSetVolatileMemory]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlsecurezeromemory"
---

## 공식 설명

> The RtlSecureZeroMemory routine securely fills a block of memory with zeros in a way that is guaranteed not to be optimized away by the compiler.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Ptr` | in, out | A pointer to the memory block to be securely filled with zeros. |  |
| `cnt` | in | The number of bytes to fill with zeros. |  |

## 반환값

RtlSecureZeroMemory returns a pointer to the memory block that was filled (*Ptr*).

## 출처

- Microsoft Learn: [RtlSecureZeroMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlsecurezeromemory)
