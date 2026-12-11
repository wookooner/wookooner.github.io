---
title: "WdBoot.sys"
ko: "Defender 초기 부팅 드라이버"
kind: "file"
aliases: []
summary: "초기 부팅 맬웨어 방지 체계에 참여하는 Microsoft Defender 드라이버다."
defined_in: "Windows 보안·가상화 구성요소"
related: ["[[VBS]]"]
status: "draft"
---

## 어떻게 쓰이나

초기 부팅 맬웨어 방지 체계에 참여하는 Microsoft Defender 드라이버다.

## 헷갈리는 점

일반 파일 검사 미니필터가 부팅 후 동작하는 것과 역할이 다르다.

## 확인 방법

수집한 「Windows 구성 요소별 파일 색인」의 `WdBoot.sys` 표기와 대조한다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/bringup/device-guard-and-credential-guard).
