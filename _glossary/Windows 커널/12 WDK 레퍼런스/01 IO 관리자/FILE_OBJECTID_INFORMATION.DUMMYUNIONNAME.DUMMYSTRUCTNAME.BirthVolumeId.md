---
title: "FILE_OBJECTID_INFORMATION.DUMMYUNIONNAME.DUMMYSTRUCTNAME.BirthVolumeId"
ko: "생성 시 볼륨 ID"
kind: field
summary: "객체 식별자가 생성될 때 파일이 있던 볼륨의 객체 식별자이며, 그 시점에 볼륨에 객체 식별자가 없었으면 0이다."
defined_in: "FILE_OBJECTID_INFORMATION의 필드 (ntifs.h)"
related: ["[[FILE_OBJECTID_INFORMATION]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_objectid_information"
---

## 공식 설명

> The object identifier of the volume on which the file resided when the object identifier was created, or zero if the volume had no object identifier at that time.

- 소속: [[FILE_OBJECTID_INFORMATION]] (`ntifs.h`)

## 출처

- Microsoft Learn: [FILE_OBJECTID_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_objectid_information)
