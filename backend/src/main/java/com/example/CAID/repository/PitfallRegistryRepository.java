package com.example.CAID.repository;

import com.example.CAID.entity.PitfallRegistry;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import java.util.Collection;
import java.util.List;

public interface PitfallRegistryRepository extends JpaRepository<PitfallRegistry, String> {
    @Query("select p from PitfallRegistry p where p.entityOrIp in :names order by p.createdAt desc limit 10")
    List<PitfallRegistry> findRecentAbout(@Param("names") Collection<String> names);
}
