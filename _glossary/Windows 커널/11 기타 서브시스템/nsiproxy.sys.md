---
title: "nsiproxy.sys"
ko: "네트워크 상태 정보 프록시"
kind: "file"
aliases: []
summary: "네트워크 상태·구성 정보에 접근하는 경로를 지원하는 Windows 시스템 드라이버다."
defined_in: "Windows 네트워크 스택"
related: ["[[NDIS]]"]
status: "draft"
---

## 어떻게 쓰이나

네트워크 상태·구성 정보에 접근하는 경로를 지원하는 Windows 시스템 드라이버다.

## 헷갈리는 점

패킷 자체를 캡처하는 프로토콜 드라이버와 역할이 다르다.

## 확인 방법

수집 문헌 085번(「Bochspwn Revolutions: Further Advancements in Detecting Kernel Infoleaks with x86 Emulation」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/ndis-filter-drivers).
