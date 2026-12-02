                                      
pragma solidity 0.8.30;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {UpgradeableBeacon} from "@openzeppelin/contracts/proxy/beacon/UpgradeableBeacon.sol";

                                   
                                                                                         
                                                 
   
                                                                                           
                                                                                        
                                                                                       
                                                     
                    
contract TwoStepUpgradeableBeacon is UpgradeableBeacon, Ownable2Step {
                                                                                                          
                                                                    
                                                                                                         

                                                                                                    
       
                                                                                            
                                                                                                  
    constructor(address implementation_, address owner_) UpgradeableBeacon(implementation_, owner_) {}

                                                                                                          
                                                                    
                                                                                                         

                                
    function transferOwnership(address newOwner) public override(Ownable, Ownable2Step) {
        Ownable2Step.transferOwnership(newOwner);
    }

                                                                                                          
                                                                    
                                                                                                         

                                
    function _transferOwnership(address newOwner) internal override(Ownable, Ownable2Step) {
        Ownable2Step._transferOwnership(newOwner);
    }
}
