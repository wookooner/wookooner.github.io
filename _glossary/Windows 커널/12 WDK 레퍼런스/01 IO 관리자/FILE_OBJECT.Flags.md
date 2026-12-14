---
title: "FILE_OBJECT.Flags"
ko: "파일 객체 플래그"
kind: field
summary: "시스템이 다음 비공개 플래그 값 중 하나 이상(비트 OR 조합)을 담는 데 사용하는 읽기 전용 멤버이다."
defined_in: "FILE_OBJECT의 필드 (wdm.h)"
related: ["[[FILE_OBJECT]]", "[[FsContext]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_file_object"
---

## 공식 설명

> A read-only member used by the system to hold one or more (a bitwise inclusive OR combination) of the following private flag values. | Flag | Meaning | |---|---| | FO_FILE_OPEN | Deprecated. | | FO_SYNCHRONOUS_IO | The file object is opened for synchronous I/O. | | FO_ALERTABLE_IO | Any wait in the I/O manager, as a result of a request made to this file object, is alertable. | | FO_NO_INTERMEDIATE

- 소속: [[FILE_OBJECT]] (`wdm.h`)

## 출처

- Microsoft Learn: [FILE_OBJECT](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_file_object)
