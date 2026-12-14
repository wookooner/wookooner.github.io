---
title: "FILE_OBJECT.IrpListLock"
ko: "IRP 리스트 스핀 락"
kind: field
summary: "파일 객체의 IRP 리스트 접근을 동기화하는 스핀 락으로 사용되는 KSPIN_LOCK 구조체에 대한 불투명 포인터이다."
defined_in: "FILE_OBJECT의 필드 (wdm.h)"
related: ["[[FILE_OBJECT]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_file_object"
---

## 공식 설명

> An opaque pointer to a KSPIN_LOCK structure that serves as the spin lock used to synchronize access to the file object's IRP list.

- 소속: [[FILE_OBJECT]] (`wdm.h`)

## 출처

- Microsoft Learn: [FILE_OBJECT](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_file_object)
