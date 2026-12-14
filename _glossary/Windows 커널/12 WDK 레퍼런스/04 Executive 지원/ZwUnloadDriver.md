---
title: "ZwUnloadDriver"
ko: "드라이버 언로드"
kind: function
summary: "ZwUnloadDriver 루틴은 시스템에서 드라이버를 언로드한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
related: ["[[RtlInitUnicodeString]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwunloaddriver"
---

## 공식 설명

> The ZwUnloadDriver routine unloads a driver from the system.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverServiceName` | in | Pointer to a counted Unicode string that specifies a path to the driver's registry key, \Registry\Machine\System\CurrentControlSet\Services\, where *DriverName* is the name of the driver. |  |

## 반환값

ZwUnloadDriver returns STATUS_SUCCESS or an error NTSTATUS value such as STATUS_INVALID_DEVICE_REQUEST.

## 출처

- Microsoft Learn: [ZwUnloadDriver](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwunloaddriver)
