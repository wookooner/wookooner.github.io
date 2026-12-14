---
title: "IRP.Tail.Overlay.DeviceQueueEntry"
ko: "장치 큐 항목"
kind: field
summary: "IRP가 드라이버의 장치 객체와 연결된 장치 큐에 대기 중이면, 이 필드가 장치 큐의 IRP들을 연결한다."
defined_in: "IRP의 필드 (wdm.h)"
related: ["[[IRP]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp"
---

## 공식 설명

> If IRPs are queued in the device queue associated with the driver's device object, this field links IRPs in the device queue.

- 소속: [[IRP]] (`wdm.h`)

## 출처

- Microsoft Learn: [IRP](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp)
