---
title: "IRP.Tail.Overlay.ListEntry"
ko: "IRP 연결용 리스트 항목"
kind: field
summary: "드라이버가 IRP의 내부 큐를 직접 관리하는 경우, 이 필드를 사용해 한 IRP를 다음 IRP에 연결한다."
defined_in: "IRP의 필드 (wdm.h)"
related: ["[[IRP]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp"
---

## 공식 설명

> If a driver manages its own internal queues of IRPs, it uses this field to link one IRP to the next.

- 소속: [[IRP]] (`wdm.h`)

## 출처

- Microsoft Learn: [IRP](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp)
