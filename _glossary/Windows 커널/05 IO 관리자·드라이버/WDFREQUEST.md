---
title: "WDFREQUEST"
ko: "WDF 요청 핸들"
kind: "type"
aliases: []
summary: "프레임워크가 한 건의 I/O 요청을 나타내는 객체의 핸들이다."
defined_in: "WDF 객체 모델"
related: ["[[WDF]]"]
status: "draft"
---

## 어떻게 쓰이나

프레임워크가 한 건의 I/O 요청을 나타내는 객체의 핸들이다.

## 헷갈리는 점

요청 콜백의 인수이며 큐 자체를 뜻하지 않는다.

## 확인 방법

수집 문헌 093번(「Escalating a Windows driver registry bug to a kernel write primitive」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/components-of-a-simple-kmdf-driver).
