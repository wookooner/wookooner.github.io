---
title: "IMAGE_INFO_EX"
ko: "확장 이미지 정보 구조체"
kind: struct
summary: "IMAGE_INFO_EX는 IMAGE_INFO 이미지 로드 정보 구조체의 확장 버전이다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
related: ["[[IMAGE_INFO]]", "[[PLOAD_IMAGE_NOTIFY_ROUTINE]]", "[[PsSetLoadImageNotifyRoutine]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_image_info_ex"
---

## 공식 설명

> IMAGE_INFO_EX is the extended version of the IMAGE_INFO load image information structure.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |

## 필드

- [[IMAGE_INFO_EX.Size|Size]] — 구조체 크기
- [[IMAGE_INFO_EX.ImageInfo|ImageInfo]] — 이미지 로드 정보
- [[IMAGE_INFO_EX.FileObject|FileObject]] — 이미지 백업 파일 객체

## 출처

- Microsoft Learn: [IMAGE_INFO_EX](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_image_info_ex)
