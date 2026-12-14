---
title: "IMAGE_INFO.SystemModeImage"
ko: "시스템 모드 이미지 여부"
kind: field
summary: "새로 로드된 드라이버 같은 커널 모드 구성 요소는 1로, 사용자 공간에 매핑된 이미지는 0으로 설정된다."
defined_in: "IMAGE_INFO의 필드 (ntddk.h)"
related: ["[[IMAGE_INFO]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_image_info"
---

## 공식 설명

> Set either to one for newly loaded kernel-mode components, such as drivers, or to zero for images that are mapped into user space.

- 소속: [[IMAGE_INFO]] (`ntddk.h`)

## 출처

- Microsoft Learn: [IMAGE_INFO](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_image_info)
