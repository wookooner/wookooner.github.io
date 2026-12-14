---
title: "RtlIoEncodeMemIoResource"
ko: "IO 리소스 기술자 갱신"
kind: function
summary: "RtlIoEncodeMemIoResource 루틴은 메모리 또는 I/O 포트 주소 범위를 설명하도록 IO_RESOURCE_DESCRIPTOR 구조체를 갱신한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlioencodememioresource"
---

## 공식 설명

> The RtlIoEncodeMemIoResource routine updates an IO_RESOURCE_DESCRIPTOR structure to describe a range of memory or I/O port addresses.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Vista and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Descriptor` | in | A pointer to the IO_RESOURCE_DESCRIPTOR structure to update. |  |
| `Type` | in | The resource type of the address range. |  |
| `Length` | in | The length, in bytes, of the range of assignable addresses. |  |
| `Alignment` | in | The alignment, in bytes, of the starting address of address range. |  |
| `MinimumAddress` | in | The minimum address that can be assigned to the device. |  |
| `MaximumAddress` | in | The maximum address that can be assigned to the device. |  |

## 반환값

RtlIoEncodeMemIoResource returns an NTSTATUS value.

## 출처

- Microsoft Learn: [RtlIoEncodeMemIoResource](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlioencodememioresource)
