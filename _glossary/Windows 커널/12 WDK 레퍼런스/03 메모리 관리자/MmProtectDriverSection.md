---
title: "MmProtectDriverSection"
ko: "드라이버 섹션 읽기 전용 보호"
kind: function
summary: "가상 보안 모드(VSM) 서비스를 이용해 로드된 드라이버의 섹션을 읽기 전용으로 보호한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmprotectdriversection"
---

## 공식 설명

> The MmProtectDriverSection read-only protects a section of a loaded driver by using the services provided by the Virtual Secure Mode (VSM).

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows Insider 19548. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `AddressWithinSection` | in | A pointer to a valid data section belonging to a driver image. |  |
| `Size` | in | This parameter is currently reserved for future usage and should be set to 0. |  |
| `Flags` | in | Specify the flags which controls the operation: MM_PROTECT_DRIVER_SECTION_ALLOW_UNLOAD – Used to specify that the driver can still be unloaded after the section has been protected. |  |

## 반환값

MmProtectDriverSection returns a NTSTATUS value which indicates the result of the operation: Return value Description STATUS_SUCCESS The operation has been successfully completed and the driver section has been successfully protected STATUS_INVALID_DEVICE_STATE Virtual Secure Mode (VSM) is…

## 출처

- Microsoft Learn: [MmProtectDriverSection](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmprotectdriversection)
