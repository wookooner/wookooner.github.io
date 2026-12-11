---
title: "http.sys"
ko: "커널 HTTP 지원 드라이버"
kind: "file"
aliases: []
summary: "Windows HTTP 서버 API의 커널 쪽 요청 수신과 큐 처리를 지원한다."
defined_in: "Windows 네트워크 스택"
related: ["[[NDIS]]"]
status: "draft"
---

## 어떻게 쓰이나

Windows HTTP 서버 API의 커널 쪽 요청 수신과 큐 처리를 지원한다.

## 헷갈리는 점

웹 응용 프로그램 자체나 모든 HTTP 클라이언트의 라이브러리가 아니다.

## 확인 방법

수집 문헌 092번(「CVE-2026-47291: Remote Code Execution in the Windows HTTP.sys」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/ndis-filter-drivers).
