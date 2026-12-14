---
title: "IRP.Tail.Overlay.DriverContext"
ko: "드라이버 컨텍스트"
kind: field
summary: "IRP가 드라이버의 장치 객체와 연결된 장치 큐에 대기하지 않는 경우, 드라이버가 최대 4개의 포인터를 저장하는 데 사용할 수 있는 필드이다."
defined_in: "IRP의 필드 (wdm.h)"
related: ["[[IRP]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp"
---

## 공식 설명

> If IRPs are not queued in the device queue associated with the driver's device object, this field can be used by the driver to store up to four pointers.

- 소속: [[IRP]] (`wdm.h`)

## 출처

- Microsoft Learn: [IRP](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp)
