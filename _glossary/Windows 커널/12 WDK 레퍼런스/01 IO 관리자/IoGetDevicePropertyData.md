---
title: "IoGetDevicePropertyData"
ko: "장치 속성 데이터 조회"
kind: function
summary: "IoGetDevicePropertyData 루틴은 장치 속성의 현재 설정을 가져온다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdevicepropertydata"
---

## 공식 설명

> The IoGetDevicePropertyData routine retrieves the current setting for a device property.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows Vista. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Pdo` | in | A pointer to the physical device object (PDO) for the device that is being queried. |  |
| `PropertyKey` | in | A pointer to a DEVPROPKEY structure that specifies the device property key. |  |
| `Lcid` | in | A locale identifier. |  |
| `Flags` |  |  |  |
| `Size` | in | The size, in bytes, of the buffer that Data points to. |  |
| `Data` | out | A pointer to the device property data. |  |
| `RequiredSize` | out | A pointer to a ULONG to receive the size of the property information that is returned at Data. |  |
| `Type` | out | A pointer to a DEVPROPTYPE value. |  |

## 반환값

IoGetDevicePropertyData returns an NTSTATUS value.

## 출처

- Microsoft Learn: [IoGetDevicePropertyData](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdevicepropertydata)
