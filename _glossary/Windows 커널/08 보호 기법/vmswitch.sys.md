---
title: "vmswitch.sys"
ko: "Hyper-V 가상 스위치 드라이버"
kind: "file"
aliases: []
summary: "가상 머신과 가상·물리 네트워크 사이의 스위칭을 지원하는 Windows 드라이버다."
defined_in: "Windows 보안·가상화 구성요소"
related: ["[[VBS]]"]
status: "draft"
---

## 어떻게 쓰이나

가상 머신과 가상·물리 네트워크 사이의 스위칭을 지원하는 Windows 드라이버다.

## 헷갈리는 점

하이퍼바이저 자체나 가상 머신 내부의 NIC 드라이버와 구별한다.

## 확인 방법

수집한 「Windows 구성 요소별 파일 색인」의 `vmswitch.sys` 표기와 대조한다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/bringup/device-guard-and-credential-guard).
