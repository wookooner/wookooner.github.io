---
title: "IMAGE_INFO.ImagePartialMap"
ko: "부분 매핑 여부"
kind: field
summary: "요청된 이미지 매핑 뷰가 전체 이미지를 매핑하지 않는 부분 뷰이면 0이 아닌 값이고, 뷰가 전체 이미지를 매핑하면 0이다."
defined_in: "IMAGE_INFO의 필드 (ntddk.h)"
related: ["[[IMAGE_INFO]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_image_info"
---

## 공식 설명

> This value is non-zero if the image mapping view called out for is a partial view that does not map the entire image; 0 if the view maps the entire image.

- 소속: [[IMAGE_INFO]] (`ntddk.h`)

## 출처

- Microsoft Learn: [IMAGE_INFO](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_image_info)
