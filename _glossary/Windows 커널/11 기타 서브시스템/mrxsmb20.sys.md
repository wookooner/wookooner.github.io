---
title: "mrxsmb20.sys"
ko: "SMB 2 이상 클라이언트 리디렉터"
kind: "file"
aliases: []
summary: "Windows의 SMB 2 계열 이상 클라이언트 파일 접근을 지원하는 시스템 이미지다."
defined_in: "Windows 네트워크 스택"
related: ["[[NDIS]]"]
status: "draft"
---

## 어떻게 쓰이나

Windows의 SMB 2 계열 이상 클라이언트 파일 접근을 지원하는 시스템 이미지다.

## 헷갈리는 점

서버 쪽 srv2.sys와 파일 이름이 비슷해도 요청 방향이 다르다.

## 확인 방법

수집한 「Windows 구성 요소별 파일 색인」의 `mrxsmb20.sys` 표기와 대조한다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/ndis-filter-drivers).
