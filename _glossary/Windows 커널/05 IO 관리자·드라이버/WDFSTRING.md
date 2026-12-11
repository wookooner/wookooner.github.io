---
title: "WDFSTRING"
ko: "WDF 문자열 객체 핸들"
kind: "type"
aliases: []
summary: "프레임워크가 관리하는 유니코드 문자열 객체를 참조한다."
defined_in: "WDF 객체 모델"
related: ["[[WDF]]"]
status: "draft"
---

## 어떻게 쓰이나

프레임워크가 관리하는 유니코드 문자열 객체를 참조한다.

## 헷갈리는 점

문자열 내용을 기술하는 UNICODE_STRING 구조체나 WCHAR 배열과는 다른 형식이다.

## 확인 방법

수집한 「Echo AutoSync: 한국어 코드 읽기」의 `WDFSTRING` 표기와 대조한다. [Microsoft Echo AutoSync 원본](https://github.com/microsoft/Windows-driver-samples/tree/bc620750290b6bd463a8168ade5e54255ab9cac7/general/echo/kmdf/driver/AutoSync). 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/components-of-a-simple-kmdf-driver).
