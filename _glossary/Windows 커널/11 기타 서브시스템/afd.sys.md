---
title: "afd.sys"
ko: "Winsock 커널 지원 드라이버"
kind: "file"
aliases: []
summary: "Windows 소켓 API가 커널 네트워크 서비스와 상호 작용하도록 지원하는 구성요소다."
defined_in: "Windows 네트워크 스택"
related: ["[[NDIS]]"]
status: "draft"
---

## 어떻게 쓰이나

Windows 소켓 API가 커널 네트워크 서비스와 상호 작용하도록 지원하는 구성요소다.

## 헷갈리는 점

TCP/IP 전송 프로토콜 구현 전체가 AFD 안에 있는 것은 아니다.

## 확인 방법

수집 문헌 047번(「Exploitation of a kernel pool overflow from a restrictive chunk size (CVE-2021-31969)」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/ndis-filter-drivers).
