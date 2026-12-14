---
title: "MmProtectMdlSystemAddress"
ko: "MDL 시스템 주소 보호 설정"
kind: function
summary: "MmProtectMdlSystemAddress 루틴은 메모리 주소 범위의 보호 유형을 설정한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmprotectmdlsystemaddress"
---

## 공식 설명

> The MmProtectMdlSystemAddress routine sets the protection type for a memory address range.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows XP and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `MemoryDescriptorList` | in | Specifies the memory address range to set the protection type for. |  |
| `NewProtect` | in | Specifies the new protection setting for the memory pages. |  |

## 반환값

MmProtectMdlSystemAddress returns an NTSTATUS code.

## 출처

- Microsoft Learn: [MmProtectMdlSystemAddress](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmprotectmdlsystemaddress)
