package com.example.CAID.repository;

import com.example.CAID.entity.EntityAlias;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.Optional;

public interface EntityAliasRepository extends JpaRepository<EntityAlias, Long> {
    Optional<EntityAlias> findByRawActorAndSourceSystem(String rawActor, String sourceSystem);
    Optional<EntityAlias> findFirstByRawActor(String rawActor);
}
