---
title: "RtlIoDecodeMemIoResource"
ko: "IO 리소스 기술자 주소 정보 반환"
kind: function
summary: "RtlIoDecodeMemIoResource 루틴은 메모리 또는 I/O 포트 주소 범위를 설명하는 IO_RESOURCE_DESCRIPTOR 구조체에 들어 있는 주소 정보를 제공한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtliodecodememioresource"
---

## 공식 설명

> The RtlIoDecodeMemIoResource routine provides the address information that is contained in an IO_RESOURCE_DESCRIPTOR structure that describes a range of memory or I/O port addresses.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Vista and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Descriptor` | in | A pointer to the IO_RESOURCE_DESCRIPTOR structure to provide the address information for. |  |
| `Alignment` | out, optional | A pointer to a variable that receives the alignment, in bytes, of the address range. |  |
| `MinimumAddress` | out, optional | A pointer to a variable that receives the minimum address of the address range. |  |
| `MaximumAddress` | out, optional | A pointer to a variable that receives the maximum address of the address range. |  |

## 반환값

RtlIoDecodeMemIoResource returns the length of the address range, in bytes.

## 출처

- Microsoft Learn: [RtlIoDecodeMemIoResource](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtliodecodememioresource)
