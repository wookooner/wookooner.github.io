---
title: "IoOpenDriverRegistryKey"
ko: "드라이버 레지스트리 키 열기"
kind: function
summary: "IoOpenDriverRegistryKey 함수를 위해 예약되어 있다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[ZwClose]]", "[[DRIVER_REGKEY_TYPE]]", "[[DRIVER_OBJECT]]", "[[ZwCreateKey]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioopendriverregistrykey"
---

## 공식 설명

> Reserved for the IoOpenDriverRegistryKey function.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 10, version 1803 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverObject` | in | A pointer to a DRIVER_OBJECT structure. | [[DRIVER_OBJECT]] |
| `RegKeyType` | in | An enumeration of type DRIVER_REGKEY_TYPE that indicates the type of the requested registry key. | [[DRIVER_REGKEY_TYPE]] |
| `DesiredAccess` | in | Specifies the ACCESS_MASK value that represents the access rights needed for the key. | [[ZwCreateKey]] |
| `Flags` | in | Set to zero. |  |
| `DriverRegKey` | out | A pointer to the HANDLE variable that, on successful return, contains a handle to the requested registry key. |  |

## 반환값

IoOpenDriverRegistryKey returns STATUS_SUCCESS if the call successfully opened a handle to the requested registry key.

## 출처

- Microsoft Learn: [IoOpenDriverRegistryKey](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioopendriverregistrykey)
