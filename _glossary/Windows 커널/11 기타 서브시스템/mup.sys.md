---
title: "mup.sys"
ko: "UNC 공급자 관리자 드라이버"
kind: "file"
aliases: []
summary: "UNC 경로 요청을 처리할 네트워크 리디렉터를 선택하는 Windows 구성요소다."
defined_in: "Windows 네트워크 스택"
related: ["[[NDIS]]"]
status: "draft"
---

## 어떻게 쓰이나

UNC 경로 요청을 처리할 네트워크 리디렉터를 선택하는 Windows 구성요소다.

## 헷갈리는 점

UNC 요청이 모두 SMB로 처리된다고 전제하지 않는다.

## 확인 방법

수집한 「Windows 구성 요소별 파일 색인」의 `mup.sys` 표기와 대조한다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/ndis-filter-drivers).
