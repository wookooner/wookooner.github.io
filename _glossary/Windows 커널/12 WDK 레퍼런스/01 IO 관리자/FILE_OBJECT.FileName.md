---
title: "FILE_OBJECT.FileName"
ko: "파일 이름"
kind: field
summary: "Buffer 멤버가 볼륨에서 열린 파일의 이름을 담는 읽기 전용 유니코드 문자열을 가리키는 UNICODE_STRING 구조체이다."
defined_in: "FILE_OBJECT의 필드 (wdm.h)"
related: ["[[FILE_OBJECT]]", "[[UNICODE_STRING]]", "[[IRP_MJ_* 코드]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_file_object"
---

## 공식 설명

> A UNICODE_STRING structure whose Buffer member points to a read-only Unicode string that holds the name of the file opened on the volume.

- 소속: [[FILE_OBJECT]] (`wdm.h`)

## 출처

- Microsoft Learn: [FILE_OBJECT](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_file_object)
