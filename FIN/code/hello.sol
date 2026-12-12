// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

contract HElloworld{

    event Hello(address indexed sender, string message);

    function hello() public pure returns (string memory)
    {
        return "Hello, world!";
    }
    
    function printHello() public {
        emit Hello(msg.sender, "testing");
    }

}