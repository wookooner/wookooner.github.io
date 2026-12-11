---
title: "SLAT"
ko: "2단계 주소 변환"
kind: "mitigation"
aliases: ["Second Level Address Translation"]
summary: "가상화 환경에서 게스트 물리 주소와 호스트 측 메모리 매핑 간 변환을 하드웨어로 지원한다."
defined_in: "Windows 부팅 및 가상화 기반 보안"
related: ["[[VBS]]"]
status: "draft"
---

## 어떻게 쓰이나

가상화 환경에서 게스트 물리 주소와 호스트 측 메모리 매핑 간 변환을 하드웨어로 지원한다.

## 헷갈리는 점

게스트가 자체 페이지 테이블로 수행하는 첫 단계 주소 변환과 구별한다.

## 확인 방법

수집 문헌 009번(「Secure Pool Internals: Dynamic KDP Behind The Hood」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/bringup/device-guard-and-credential-guard).
