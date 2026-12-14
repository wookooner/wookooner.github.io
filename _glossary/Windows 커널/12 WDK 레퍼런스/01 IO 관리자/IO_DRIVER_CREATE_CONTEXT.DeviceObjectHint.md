---
title: "IO_DRIVER_CREATE_CONTEXT.DeviceObjectHint"
ko: "장치 객체 힌트"
kind: field
summary: "IO_DRIVER_CREATE_CONTEXT를 사용해 FltCreateFileEx2 루틴에 추가 생성 매개변수를 전달하는 경우, 이 멤버는 NULL이어야 한다."
defined_in: "IO_DRIVER_CREATE_CONTEXT의 필드 (ntddk.h)"
related: ["[[IO_DRIVER_CREATE_CONTEXT]]", "[[IoCreateFileEx]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_io_driver_create_context"
---

## 공식 설명

> If IO_DRIVER_CREATE_CONTEXT is being used to pass additional create parameters to the FltCreateFileEx2 routine, this member must be NULL.

- 소속: [[IO_DRIVER_CREATE_CONTEXT]] (`ntddk.h`)

## 출처

- Microsoft Learn: [IO_DRIVER_CREATE_CONTEXT](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_io_driver_create_context)
