---
title: "SRB"
ko: "스토리지 요청 블록"
kind: "concept"
aliases: ["Storage request block"]
summary: "클래스·포트·미니포트 등 스토리지 계층 사이에서 작업을 기술하는 요청 블록이다."
defined_in: "Windows 스토리지 스택"
related: ["[[File system driver]]"]
status: "draft"
autolink: false
---

## 어떻게 쓰이나

클래스·포트·미니포트 등 스토리지 계층 사이에서 작업을 기술하는 요청 블록이다.

## 헷갈리는 점

범용 I/O 요청인 IRP와 SRB를 같은 구조체로 읽으면 안 된다.

## 확인 방법

[Windows 스토리지 드라이버 구조](https://learn.microsoft.com/en-us/windows-hardware/drivers/storage/storage-driver-architecture)에서 복수형 `storage request blocks (SRBs)`가 등장하는 단락을 읽는다. 클래스 드라이버가 만든 요청을 포트 드라이버가 어떻게 받아들이는지 확인한다.
