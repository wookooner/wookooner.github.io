---
title: "IoGetDeviceInterfaceAlias"
ko: "장치 인터페이스 별칭 조회"
kind: function
summary: "IoGetDeviceInterfaceAlias 루틴은 별칭이 있으면 지정한 장치 인터페이스 인스턴스의 별칭 장치 인터페이스를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdeviceinterfacealias"
---

## 공식 설명

> The IoGetDeviceInterfaceAlias routine returns the alias device interface of the specified device interface instance, if the alias exists.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SymbolicLinkName` | in | Pointer to the name of the device interface instance for which to retrieve an alias. |  |
| `AliasInterfaceClassGuid` | in | Pointer to a GUID specifying the interface class of the alias to retrieve. |  |
| `AliasSymbolicLinkName` | out | Specifies a pointer to a NULL Unicode string. |  |

## 반환값

IoGetDeviceInterfaceAlias returns STATUS_SUCCESS if the call was successful.

## 출처

- Microsoft Learn: [IoGetDeviceInterfaceAlias](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdeviceinterfacealias)
