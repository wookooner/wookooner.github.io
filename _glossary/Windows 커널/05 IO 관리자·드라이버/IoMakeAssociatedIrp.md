---
title: "IoMakeAssociatedIrp"
ko: "연관 IRP 생성"
kind: "function"
aliases: []
summary: "상위 요청을 나누어 처리하기 위해 마스터 IRP와 연관된 IRP를 만든다."
defined_in: "WDM I/O 관리자"
related: ["[[IRP]]"]
status: "draft"
---

## 어떻게 쓰이나

상위 요청을 나누어 처리하기 위해 마스터 IRP와 연관된 IRP를 만든다.

## 헷갈리는 점

모든 드라이버가 임의로 사용하는 일반 복제 API가 아니다.

## 확인 방법

[_IRP (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp)에서 `IoMakeAssociatedIrp` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iomakeassociatedirp).
