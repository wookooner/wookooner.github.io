---
title: "IO_STACK_LOCATION.FileObject"
ko: "파일 객체"
kind: field
summary: "DeviceObject 포인터와 연결된 파일 객체가 있다면 이를 나타내는 FILE_OBJECT 구조체에 대한 포인터이다."
defined_in: "IO_STACK_LOCATION의 필드 (wdm.h)"
related: ["[[IO_STACK_LOCATION]]", "[[FILE_OBJECT]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_stack_location"
---

## 공식 설명

> A pointer to a FILE_OBJECT structure that represents the file object, if any, that is associated with DeviceObject pointer.

- 소속: [[IO_STACK_LOCATION]] (`wdm.h`)

## 출처

- Microsoft Learn: [IO_STACK_LOCATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_stack_location)
