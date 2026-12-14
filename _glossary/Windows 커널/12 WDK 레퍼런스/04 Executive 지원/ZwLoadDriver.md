---
title: "ZwLoadDriver"
ko: "드라이버 로드"
kind: function
summary: "ZwLoadDriver 루틴은 드라이버를 시스템에 로드한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
related: ["[[RtlInitUnicodeString]]", "[[ZwUnloadDriver]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwloaddriver"
---

## 공식 설명

> The ZwLoadDriver routine loads a driver into the system.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverServiceName` | in | Pointer to a counted Unicode string that specifies a path to the driver's registry key, \Registry\Machine\System\CurrentControlSet\Services\\, where is the name of the driver. |  |

## 반환값

ZwLoadDriver returns STATUS_SUCCESS or an appropriate error NTSTATUS value.

## 출처

- Microsoft Learn: [ZwLoadDriver](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwloaddriver)
