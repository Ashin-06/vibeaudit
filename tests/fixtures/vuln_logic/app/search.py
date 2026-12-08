class Searcher:
    def search(self, seed_prompt: str, generations: int, population_size: int) -> dict:
        population = [seed_prompt] * population_size
        for _ in range(generations):
            population = [p + "!" for p in population]
        return {"best": population[0]}
