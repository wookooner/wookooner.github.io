---
title: "UNICODE_STRING.Buffer"
ko: "문자열 버퍼 포인터"
kind: field
summary: "UNICODE_STRING 안에 저장되는 포인터. 문자열 본문은 이 주소가 가리키는 버퍼에 있다."
defined_in: "UNICODE_STRING의 필드 (ntdef.h)"
related: ["[[UNICODE_STRING]]"]
status: checked
---

## 어떻게 쓰이나

문자열 본문을 읽을 때는 [[UNICODE_STRING]]의 `Length`를 바이트 단위로 해석한다. 포인터 필드가 들어 있는 구조체와 문자열의 저장 위치는 다를 수 있다. 타입 선언만으로 버퍼가 어느 풀에 있는지 알 수 없다.

## 확인 방법

[Microsoft Learn의 UNICODE_STRING 설명](https://learn.microsoft.com/en-us/windows/win32/api/ntdef/ns-ntdef-_unicode_string)에는 `PWSTR Buffer`, 이 맵의 WDK·SDK 10.0.26100.6584 `ntdef.h` 일반 C 선언에는 `PWCH Buffer`로 표기된다. 두 자료에서 포인터와 길이 단위를 대조했다 (2026-12-15).
