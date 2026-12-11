---
title: "WdFilter.sys"
ko: "Defender 파일 시스템 미니필터"
kind: "file"
aliases: []
summary: "Microsoft Defender의 파일 I/O 관찰과 검사 경로에 참여하는 미니필터다."
defined_in: "Windows 보안·가상화 구성요소"
related: ["[[VBS]]"]
status: "draft"
---

## 어떻게 쓰이나

Microsoft Defender의 파일 I/O 관찰과 검사 경로에 참여하는 미니필터다.

## 헷갈리는 점

필터를 조율하는 운영체제의 fltmgr.sys와는 다른 구성요소다.

## 확인 방법

수집한 「Windows 구성 요소별 파일 색인」의 `WdFilter.sys` 표기와 대조한다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/bringup/device-guard-and-credential-guard).
