---
title: "FILE_OBJECTID_INFORMATION"
ko: "파일 객체 ID 정보"
kind: struct
summary: "FILE_OBJECTID_INFORMATION 구조체에 대한 설명이다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[ZwQueryDirectoryFile]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_objectid_information"
---

## 공식 설명

> Learn more about the FILE_OBJECTID_INFORMATION structure.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 최소 지원 | Windows 2000 |

## 필드

- [[FILE_OBJECTID_INFORMATION.FileReference|FileReference]] — 파일 참조 번호
- [[FILE_OBJECTID_INFORMATION.ObjectId|ObjectId]] — 파일 객체 ID
- [[FILE_OBJECTID_INFORMATION.DUMMYUNIONNAME|DUMMYUNIONNAME]]
- [[FILE_OBJECTID_INFORMATION.DUMMYUNIONNAME.DUMMYSTRUCTNAME|DUMMYUNIONNAME.DUMMYSTRUCTNAME]]
- [[FILE_OBJECTID_INFORMATION.DUMMYUNIONNAME.DUMMYSTRUCTNAME.BirthVolumeId|DUMMYUNIONNAME.DUMMYSTRUCTNAME.BirthVolumeId]] — 생성 시 볼륨 ID
- [[FILE_OBJECTID_INFORMATION.DUMMYUNIONNAME.DUMMYSTRUCTNAME.BirthObjectId|DUMMYUNIONNAME.DUMMYSTRUCTNAME.BirthObjectId]] — 생성 시 객체 ID
- [[FILE_OBJECTID_INFORMATION.DUMMYUNIONNAME.DUMMYSTRUCTNAME.DomainId|DUMMYUNIONNAME.DUMMYSTRUCTNAME.DomainId]] — 도메인 ID
- [[FILE_OBJECTID_INFORMATION.DUMMYUNIONNAME.ExtendedInfo|DUMMYUNIONNAME.ExtendedInfo]] — 확장 정보

## 출처

- Microsoft Learn: [FILE_OBJECTID_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_objectid_information)
