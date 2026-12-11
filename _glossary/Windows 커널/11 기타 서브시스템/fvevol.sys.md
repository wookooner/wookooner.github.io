---
title: "fvevol.sys"
ko: "BitLocker 볼륨 필터"
kind: "file"
aliases: []
summary: "BitLocker의 볼륨 수준 암호화 경로를 지원하는 Windows 드라이버다."
defined_in: "Windows 파일·스토리지 스택"
related: ["[[File system driver]]"]
status: "draft"
---

## 어떻게 쓰이나

BitLocker의 볼륨 수준 암호화 경로를 지원하는 Windows 드라이버다.

## 헷갈리는 점

파일 하나씩 적용되는 파일 시스템 암호화와 층위가 다르다.

## 확인 방법

수집한 「Windows 구성 요소별 파일 색인」의 `fvevol.sys` 표기와 대조한다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/storage/storage-driver-architecture).
