---
title: "IoInvalidateDeviceRelations"
ko: "장치 관계 무효화 알림"
kind: function
summary: "IoInvalidateDeviceRelations 루틴은 장치의 관계(버스 관계, 꺼내기 관계, 제거 관계, 대상 장치 관계 등)가 변경되었음을 PnP 관리자에게 알린다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioinvalidatedevicerelations"
---

## 공식 설명

> The IoInvalidateDeviceRelations routine notifies the PnP manager that the relations for a device (such as bus relations, ejection relations, removal relations, and the target device relation) have changed.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Pointer to the PDO for the device. |  |
| `Type` | in | Specifies a DEVICE_RELATION_TYPE enumeration value that describes the type of relations that have changed. |  |

## 출처

- Microsoft Learn: [IoInvalidateDeviceRelations](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioinvalidatedevicerelations)
