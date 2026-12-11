---
title: "tcpip.sys"
ko: "Windows TCP/IP 드라이버"
kind: "file"
aliases: []
summary: "Windows에서 IP와 TCP 등 전송·네트워크 프로토콜 처리를 담당하는 시스템 이미지다."
defined_in: "Windows 네트워크 스택"
related: ["[[NDIS]]"]
status: "draft"
---

## 어떻게 쓰이나

Windows에서 IP와 TCP 등 전송·네트워크 프로토콜 처리를 담당하는 시스템 이미지다.

## 헷갈리는 점

NDIS 런타임이나 Winsock 사용자 모드 라이브러리와 구분한다.

## 확인 방법

수집 문헌 017번(「Understanding Network Access in Windows AppContainers」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/ndis-filter-drivers).
