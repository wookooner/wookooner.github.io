---
title: "IO_STACK_LOCATION.Parameters"
ko: "함수별 매개변수"
kind: field
summary: "MajorFunction과 MinorFunction에 담긴 IRP 주/보조 함수 코드 값에 따라 달라지는 공용체이다."
defined_in: "IO_STACK_LOCATION의 필드 (wdm.h)"
related: ["[[IO_STACK_LOCATION]]", "[[MajorFunction]]", "[[DeviceIoControl]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_stack_location"
---

## 공식 설명

> A union that depends on the major and minor IRP function code values contained in MajorFunction and MinorFunction.

- 소속: [[IO_STACK_LOCATION]] (`wdm.h`)

## 출처

- Microsoft Learn: [IO_STACK_LOCATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_stack_location)
