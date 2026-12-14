---
title: "IMAGE_INFO"
ko: "이미지 정보 구조체"
kind: struct
aliases: ["PIPAGE_INFO"]
summary: "드라이버의 이미지 로드 루틴(PLOAD_IMAGE_NOTIFY_ROUTINE)이 이미지 정보를 지정하는 데 사용한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
related: ["[[IMAGE_INFO_EX]]", "[[PLOAD_IMAGE_NOTIFY_ROUTINE]]", "[[PsSetLoadImageNotifyRoutine]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_image_info"
---

## 공식 설명

> Used by driver's load-image routine (PLOAD_IMAGE_NOTIFY_ROUTINE) to specify image information.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |

## 필드

- [[IMAGE_INFO.Properties|Properties]] — 이미지 속성 비트
- [[IMAGE_INFO.ImageAddressingMode|ImageAddressingMode]] — 이미지 주소 지정 모드
- [[IMAGE_INFO.SystemModeImage|SystemModeImage]] — 시스템 모드 이미지 여부
- [[IMAGE_INFO.ImageMappedToAllPids|ImageMappedToAllPids]] — 모든 PID에 매핑 여부
- [[IMAGE_INFO.ExtendedInfoPresent|ExtendedInfoPresent]] — 확장 정보 존재 여부
- [[IMAGE_INFO.MachineTypeMismatch|MachineTypeMismatch]] — 머신 유형 불일치
- [[IMAGE_INFO.ImageSignatureLevel|ImageSignatureLevel]] — 이미지 서명 수준
- [[IMAGE_INFO.ImageSignatureType|ImageSignatureType]] — 이미지 서명 유형
- [[IMAGE_INFO.ImagePartialMap|ImagePartialMap]] — 부분 매핑 여부
- [[IMAGE_INFO.Reserved|Reserved]] — 예약됨
- [[IMAGE_INFO.ImageBase|ImageBase]] — 이미지 기준 주소
- [[IMAGE_INFO.ImageSelector|ImageSelector]] — 이미지 선택자
- [[IMAGE_INFO.ImageSize|ImageSize]] — 이미지 크기
- [[IMAGE_INFO.ImageSectionNumber|ImageSectionNumber]] — 이미지 섹션 번호

## 출처

- Microsoft Learn: [IMAGE_INFO](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_image_info)
