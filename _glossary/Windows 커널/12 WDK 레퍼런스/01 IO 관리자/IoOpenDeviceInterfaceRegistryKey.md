---
title: "IoOpenDeviceInterfaceRegistryKey"
ko: "장치 인터페이스 레지스트리 키 열기"
kind: function
summary: "IoOpenDeviceInterfaceRegistryKey 루틴은 특정 장치 인터페이스 인스턴스의 정보를 저장하기 위한 레지스트리 키의 핸들을 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioopendeviceinterfaceregistrykey"
---

## 공식 설명

> The IoOpenDeviceInterfaceRegistryKey routine returns a handle to a registry key for storing information about a particular device interface instance.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SymbolicLinkName` | in | Pointer to a string identifying the device interface instance. |  |
| `DesiredAccess` | in | Specifies the ACCESS_MASK value that represents the access the caller requires to the key, such as KEY_READ, KEY_WRITE, or KEY_ALL_ACCESS. |  |
| `DeviceInterfaceRegKey` | out | Pointer to a returned handle to the requested registry key if the call is successful. |  |

## 반환값

IoOpenDeviceInterfaceRegistryKey returns STATUS_SUCCESS if the call was successful.

## 출처

- Microsoft Learn: [IoOpenDeviceInterfaceRegistryKey](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioopendeviceinterfaceregistrykey)
