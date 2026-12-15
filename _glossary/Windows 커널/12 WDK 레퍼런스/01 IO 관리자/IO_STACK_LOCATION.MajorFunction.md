---
title: "IO_STACK_LOCATION.MajorFunction"
ko: "IRP 주 함수 코드"
kind: field
summary: "수행할 I/O 작업의 유형을 나타내는 IRP 주 함수 코드이다."
defined_in: "IO_STACK_LOCATION의 필드 (wdm.h)"
related: ["[[IO_STACK_LOCATION]]"]
autolink: false
status: checked
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_stack_location"
---

## 공식 설명

> The IRP major function code indicating the type of I/O operation to be performed.

- 소속: [[IO_STACK_LOCATION]] (`wdm.h`)
- 이 필드는 요청 종류를 나타내는 `UCHAR`다. [DRIVER_OBJECT](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_driver_object)의 [[DRIVER_OBJECT.MajorFunction|동명 배열]]은 디스패치 루틴을 담는다. 두 선언을 대조했다 (2026-12-15).

## 출처

- Microsoft Learn: [IO_STACK_LOCATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_stack_location)
